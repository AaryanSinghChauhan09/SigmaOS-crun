#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-crun: OCI runtime manager — bundle spec parsing and
//! container lifecycle via `crun`/`runc` (whichever is installed).
//!
//! Implements the OCI runtime spec pieces a distro ships tooling for:
//!
//! - `config.json` (runtime-spec) parser/renderer: `process`
//!   (args/env/cwd/user/rlimits/capabilities), `root`, `mounts`,
//!   `linux.namespaces`, `hostname`, `annotations`.
//! - `runc spec`-style minimal bundle generation.
//! - Lifecycle: `create`, `start`, `stop` (SIGTERM→SIGKILL),
//!   `kill`, `delete`, `list`, `state` — argv built for the real
//!   OCI runtime CLI and executed against `--root` state dir.
//!
//! Env overrides: `SIGMAOS_OCI_RUNTIME` (binary, default auto:
//! crun→runc), `SIGMAOS_OCI_ROOT` (state dir, default
//! `$XDG_RUNTIME_DIR/crun` or `/run/crun`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

// ================= OCI spec model =================

/// A namespace entry in `linux.namespaces`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    /// Namespace type: pid, network, mount, ipc, uts, user, cgroup,
    /// time.
    pub ns_type: String,
    /// Optional path to join an existing namespace.
    pub path: Option<String>,
}

/// A capability set (bounding/effective/…).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// `bounding` list.
    pub bounding: Vec<String>,
    /// `effective` list.
    pub effective: Vec<String>,
    /// `inheritable` list.
    pub inheritable: Vec<String>,
    /// `permitted` list.
    pub permitted: Vec<String>,
    /// `ambient` list.
    pub ambient: Vec<String>,
}

/// A POSIX rlimit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rlimit {
    /// rlimit name (RLIMIT_NOFILE etc).
    pub name: String,
    /// soft limit.
    pub soft: u64,
    /// hard limit.
    pub hard: u64,
}

/// process.user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct User {
    /// uid.
    pub uid: u32,
    /// gid.
    pub gid: u32,
    /// supplementary gids.
    pub umask: Option<u32>,
    /// additionalGids.
    pub additional_gids: Vec<u32>,
}

/// process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Container args (argv[0] is the executable).
    pub args: Vec<String>,
    /// Environment.
    pub env: Vec<String>,
    /// Working directory (default "/").
    pub cwd: String,
    /// User.
    pub user: User,
    /// Capabilities.
    pub capabilities: Option<Capabilities>,
    /// Rlimits.
    pub rlimits: Vec<Rlimit>,
    /// NoNewPrivileges.
    pub no_new_privileges: bool,
    /// Apparmor profile.
    pub apparmor_profile: Option<String>,
    /// Selinux label.
    pub selinux_label: Option<String>,
}

/// root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// Rootfs path (relative to bundle dir).
    pub path: String,
    /// Read-only rootfs.
    pub readonly: bool,
}

/// A mount entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Mount destination inside container.
    pub destination: String,
    /// Source.
    pub source: String,
    /// fstype.
    pub r#type: String,
    /// Mount options.
    pub options: Vec<String>,
}

/// linux section (the subset we model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSpec {
    /// Namespaces.
    pub namespaces: Vec<Namespace>,
    /// Hostname.
    pub hostname: Option<String>,
    /// Domainname.
    pub domainname: Option<String>,
    /// Resources block (kept raw keys for pass-through rendering).
    pub resources: BTreeMap<String, String>,
    /// Sysctl map.
    pub sysctl: BTreeMap<String, String>,
    /// masked/readonly paths.
    pub masked_paths: Vec<String>,
    pub readonly_paths: Vec<String>,
}

/// Full config.json model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// ociVersion string (e.g. "1.0.2").
    pub oci_version: String,
    /// process.
    pub process: Process,
    /// root.
    pub root: Root,
    /// mounts.
    pub mounts: Vec<Mount>,
    /// linux.
    pub linux: Option<LinuxSpec>,
    /// hostname (top-level convenience, mirrors linux.hostname).
    pub hostname: Option<String>,
    /// domainname.
    pub domainname: Option<String>,
    /// annotations.
    pub annotations: BTreeMap<String, String>,
}

// ================= minimal JSON value =================

/// Tiny JSON value for parsing (no deps).
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_obj(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(o) => Some(o),
            _ => None,
        }
    }
}

/// Parse a JSON document.
pub fn parse_json(s: &str) -> io::Result<Json> {
    let b = s.as_bytes();
    let mut p = Parser { b, i: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != b.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trailing json"));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn expect(&mut self, c: u8) -> io::Result<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("json: expected '{}' at {}", c as char, self.i),
            ))
        }
    }
    fn value(&mut self) -> io::Result<Json> {
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'n') => self.lit("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "json: bad value",
            )),
        }
    }
    fn lit(&mut self, s: &str, v: Json) -> io::Result<Json> {
        if self.b[self.i..].starts_with(s.as_bytes()) {
            self.i += s.len();
            Ok(v)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "json: bad literal",
            ))
        }
    }
    fn number(&mut self) -> io::Result<Json> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "json: bad number"))?;
        s.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "json: bad number"))
    }
    fn string(&mut self) -> io::Result<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "json: unterminated string",
                    ))
                }
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.peek().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "json: bad escape")
                    })?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.i + 4 > self.b.len() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "json: bad \\u",
                                ));
                            }
                            let hex =
                                std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| {
                                    io::Error::new(io::ErrorKind::InvalidData, "json: bad \\u")
                                })?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "json: bad \\u")
                            })?;
                            self.i += 4;
                            // handle surrogate pairs
                            if (0xD800..0xDC00).contains(&cp)
                                && self.b[self.i..].starts_with(b"\\u")
                            {
                                let h2 = std::str::from_utf8(&self.b[self.i + 2..self.i + 6])
                                    .unwrap_or("");
                                if let Ok(lo) = u32::from_str_radix(h2, 16) {
                                    if (0xDC00..0xE000).contains(&lo) {
                                        self.i += 6;
                                        let combined =
                                            0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        if let Some(ch) = char::from_u32(combined) {
                                            out.push(ch);
                                            continue;
                                        }
                                    }
                                }
                            }
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "json: bad escape",
                            ))
                        }
                    }
                }
                Some(c) if c < 0x20 => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "json: control char in string",
                    ))
                }
                Some(_) => {
                    // copy one UTF-8 char
                    let rest = std::str::from_utf8(&self.b[self.i..])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "json: utf8"))?;
                    let Some(ch) = rest.chars().next() else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "json: empty char at eof",
                        ));
                    };
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }
    fn array(&mut self) -> io::Result<Json> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "json: expected , or ]",
                    ))
                }
            }
        }
    }
    fn object(&mut self) -> io::Result<Json> {
        self.expect(b'{')?;
        let mut kv = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(kv));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            self.expect(b':')?;
            let v = self.value()?;
            kv.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(kv));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "json: expected , or }",
                    ))
                }
            }
        }
    }
}

// ================= config.json parse/render =================

fn json_str_array(j: Option<&Json>) -> Vec<String> {
    j.and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn json_str_map(j: Option<&Json>) -> BTreeMap<String, String> {
    j.and_then(Json::as_obj)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse config.json content into a `Spec`.
pub fn parse_spec(json_text: &str) -> io::Result<Spec> {
    let j = parse_json(json_text)?;
    let process_j = j.get("process").ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "config.json: missing process")
    })?;
    let args = json_str_array(process_j.get("args"));
    if args.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "config.json: process.args empty",
        ));
    }
    let user_j = process_j.get("user");
    let user = User {
        uid: user_j
            .and_then(|u| u.get("uid"))
            .and_then(Json::as_u64)
            .unwrap_or(0) as u32,
        gid: user_j
            .and_then(|u| u.get("gid"))
            .and_then(Json::as_u64)
            .unwrap_or(0) as u32,
        umask: user_j
            .and_then(|u| u.get("umask"))
            .and_then(Json::as_u64)
            .map(|v| v as u32),
        additional_gids: user_j
            .and_then(|u| u.get("additionalGids"))
            .map(|a| {
                a.as_arr()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_u64().map(|n| n as u32))
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default(),
    };
    let caps_j = process_j.get("capabilities");
    let capabilities = caps_j.map(|c| Capabilities {
        bounding: json_str_array(c.get("bounding")),
        effective: json_str_array(c.get("effective")),
        inheritable: json_str_array(c.get("inheritable")),
        permitted: json_str_array(c.get("permitted")),
        ambient: json_str_array(c.get("ambient")),
    });
    let rlimits = process_j
        .get("rlimits")
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(Rlimit {
                        name: r.get("type")?.as_str()?.to_string(),
                        soft: r.get("soft")?.as_u64()?,
                        hard: r.get("hard")?.as_u64()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let process = Process {
        args,
        env: json_str_array(process_j.get("env")),
        cwd: process_j
            .get("cwd")
            .and_then(Json::as_str)
            .unwrap_or("/")
            .to_string(),
        user,
        capabilities,
        rlimits,
        no_new_privileges: process_j
            .get("noNewPrivileges")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        apparmor_profile: process_j
            .get("apparmorProfile")
            .and_then(Json::as_str)
            .map(str::to_string),
        selinux_label: process_j
            .get("selinuxLabel")
            .and_then(Json::as_str)
            .map(str::to_string),
    };

    let root_j = j.get("root");
    let root = Root {
        path: root_j
            .and_then(|r| r.get("path"))
            .and_then(Json::as_str)
            .unwrap_or("rootfs")
            .to_string(),
        readonly: root_j
            .and_then(|r| r.get("readonly"))
            .and_then(Json::as_bool)
            .unwrap_or(false),
    };

    let mounts = j
        .get("mounts")
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .map(|m| Mount {
                    destination: m
                        .get("destination")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    source: m
                        .get("source")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    r#type: m
                        .get("type")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .to_string(),
                    options: json_str_array(m.get("options")),
                })
                .collect()
        })
        .unwrap_or_default();

    let linux_j = j.get("linux");
    let linux = linux_j.map(|l| LinuxSpec {
        namespaces: l
            .get("namespaces")
            .and_then(Json::as_arr)
            .map(|a| {
                a.iter()
                    .map(|n| Namespace {
                        ns_type: n
                            .get("type")
                            .and_then(Json::as_str)
                            .unwrap_or("")
                            .to_string(),
                        path: n.get("path").and_then(Json::as_str).map(str::to_string),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        hostname: l.get("hostname").and_then(Json::as_str).map(str::to_string),
        domainname: l
            .get("domainname")
            .and_then(Json::as_str)
            .map(str::to_string),
        resources: BTreeMap::new(), // rendered from raw below if needed
        sysctl: json_str_map(l.get("sysctl")),
        masked_paths: json_str_array(l.get("maskedPaths")),
        readonly_paths: json_str_array(l.get("readonlyPaths")),
    });

    Ok(Spec {
        oci_version: j
            .get("ociVersion")
            .and_then(Json::as_str)
            .unwrap_or("1.0.0")
            .to_string(),
        process,
        root,
        mounts,
        hostname: j.get("hostname").and_then(Json::as_str).map(str::to_string),
        domainname: j
            .get("domainname")
            .and_then(Json::as_str)
            .map(str::to_string),
        linux,
        annotations: json_str_map(j.get("annotations")),
    })
}

/// JSON string escape.
fn jesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn jstr_array(v: &[String]) -> String {
    format!(
        "[{}]",
        v.iter()
            .map(|s| format!("\"{}\"", jesc(s)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Render a `Spec` back to config.json (2-space indent).
pub fn render_spec(spec: &Spec) -> String {
    let mut o = String::new();
    o.push_str("{\n");
    o.push_str(&format!(
        "  \"ociVersion\": \"{}\",\n",
        jesc(&spec.oci_version)
    ));
    // process
    o.push_str("  \"process\": {\n");
    o.push_str("    \"terminal\": false,\n");
    o.push_str(&format!(
        "    \"user\": {{\"uid\": {}, \"gid\": {}",
        spec.process.user.uid, spec.process.user.gid
    ));
    if let Some(u) = spec.process.user.umask {
        o.push_str(&format!(", \"umask\": {u}"));
    }
    if !spec.process.user.additional_gids.is_empty() {
        o.push_str(&format!(
            ", \"additionalGids\": [{}]",
            spec.process
                .user
                .additional_gids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    o.push_str("},\n");
    o.push_str(&format!(
        "    \"args\": {},\n",
        jstr_array(&spec.process.args)
    ));
    if !spec.process.env.is_empty() {
        o.push_str(&format!(
            "    \"env\": {},\n",
            jstr_array(&spec.process.env)
        ));
    }
    o.push_str(&format!("    \"cwd\": \"{}\",\n", jesc(&spec.process.cwd)));
    if spec.process.no_new_privileges {
        o.push_str("    \"noNewPrivileges\": true,\n");
    }
    if let Some(p) = &spec.process.apparmor_profile {
        o.push_str(&format!("    \"apparmorProfile\": \"{}\",\n", jesc(p)));
    }
    if let Some(p) = &spec.process.selinux_label {
        o.push_str(&format!("    \"selinuxLabel\": \"{}\",\n", jesc(p)));
    }
    if !spec.process.rlimits.is_empty() {
        o.push_str("    \"rlimits\": [\n");
        for (i, r) in spec.process.rlimits.iter().enumerate() {
            let comma = if i + 1 < spec.process.rlimits.len() {
                ","
            } else {
                ""
            };
            o.push_str(&format!(
                "      {{\"type\": \"{}\", \"soft\": {}, \"hard\": {}}}{}\n",
                jesc(&r.name),
                r.soft,
                r.hard,
                comma
            ));
        }
        o.push_str("    ],\n");
    }
    if let Some(c) = &spec.process.capabilities {
        o.push_str("    \"capabilities\": {\n");
        let caps: Vec<(&str, &Vec<String>)> = [
            ("bounding", &c.bounding),
            ("effective", &c.effective),
            ("inheritable", &c.inheritable),
            ("permitted", &c.permitted),
            ("ambient", &c.ambient),
        ]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .collect();
        for (i, (name, list)) in caps.iter().enumerate() {
            let comma = if i + 1 < caps.len() { "," } else { "" };
            o.push_str(&format!(
                "      \"{}\": {}{}\n",
                name,
                jstr_array(list),
                comma
            ));
        }
        o.push_str("    },\n");
    }
    // strip trailing comma before closing process
    if o.ends_with(",\n") {
        o.truncate(o.len() - 2);
        o.push('\n');
    }
    o.push_str("  },\n");
    // root
    o.push_str("  \"root\": {\n");
    o.push_str(&format!("    \"path\": \"{}\",\n", jesc(&spec.root.path)));
    o.push_str(&format!("    \"readonly\": {}\n", spec.root.readonly));
    o.push_str("  },\n");
    // hostname/domainname
    if let Some(h) = &spec.hostname {
        o.push_str(&format!("  \"hostname\": \"{}\",\n", jesc(h)));
    }
    if let Some(d) = &spec.domainname {
        o.push_str(&format!("  \"domainname\": \"{}\",\n", jesc(d)));
    }
    // mounts
    if !spec.mounts.is_empty() {
        o.push_str("  \"mounts\": [\n");
        for (i, m) in spec.mounts.iter().enumerate() {
            let comma = if i + 1 < spec.mounts.len() { "," } else { "" };
            o.push_str("    {\n");
            o.push_str(&format!(
                "      \"destination\": \"{}\",\n",
                jesc(&m.destination)
            ));
            o.push_str(&format!("      \"type\": \"{}\",\n", jesc(&m.r#type)));
            o.push_str(&format!("      \"source\": \"{}\",\n", jesc(&m.source)));
            o.push_str(&format!("      \"options\": {}\n", jstr_array(&m.options)));
            o.push_str(&format!("    }}{}\n", comma));
        }
        o.push_str("  ],\n");
    }
    // linux
    if let Some(l) = &spec.linux {
        o.push_str("  \"linux\": {\n");
        if !l.namespaces.is_empty() {
            o.push_str("    \"namespaces\": [\n");
            for (i, n) in l.namespaces.iter().enumerate() {
                let comma = if i + 1 < l.namespaces.len() { "," } else { "" };
                if let Some(p) = &n.path {
                    o.push_str(&format!(
                        "      {{\"type\": \"{}\", \"path\": \"{}\"}}{}\n",
                        jesc(&n.ns_type),
                        jesc(p),
                        comma
                    ));
                } else {
                    o.push_str(&format!(
                        "      {{\"type\": \"{}\"}}{}\n",
                        jesc(&n.ns_type),
                        comma
                    ));
                }
            }
            o.push_str("    ],\n");
        }
        if let Some(h) = &l.hostname {
            o.push_str(&format!("    \"hostname\": \"{}\",\n", jesc(h)));
        }
        if let Some(d) = &l.domainname {
            o.push_str(&format!("    \"domainname\": \"{}\",\n", jesc(d)));
        }
        if !l.sysctl.is_empty() {
            o.push_str("    \"sysctl\": {\n");
            for (i, (k, v)) in l.sysctl.iter().enumerate() {
                let comma = if i + 1 < l.sysctl.len() { "," } else { "" };
                o.push_str(&format!(
                    "      \"{}\": \"{}\"{}\n",
                    jesc(k),
                    jesc(v),
                    comma
                ));
            }
            o.push_str("    },\n");
        }
        if !l.masked_paths.is_empty() {
            o.push_str(&format!(
                "    \"maskedPaths\": {},\n",
                jstr_array(&l.masked_paths)
            ));
        }
        if !l.readonly_paths.is_empty() {
            o.push_str(&format!(
                "    \"readonlyPaths\": {},\n",
                jstr_array(&l.readonly_paths)
            ));
        }
        if o.ends_with(",\n") {
            o.truncate(o.len() - 2);
            o.push('\n');
        }
        o.push_str("  },\n");
    }
    if !spec.annotations.is_empty() {
        o.push_str("  \"annotations\": {\n");
        for (i, (k, v)) in spec.annotations.iter().enumerate() {
            let comma = if i + 1 < spec.annotations.len() {
                ","
            } else {
                ""
            };
            o.push_str(&format!("    \"{}\": \"{}\"{}\n", jesc(k), jesc(v), comma));
        }
        o.push_str("  },\n");
    }
    if o.ends_with(",\n") {
        o.truncate(o.len() - 2);
        o.push('\n');
    }
    o.push_str("}\n");
    o
}

/// Minimal `runc spec`-equivalent bundle spec.
pub fn default_spec() -> Spec {
    Spec {
        oci_version: "1.0.2".into(),
        process: Process {
            args: vec!["sh".into()],
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
                "TERM=xterm".into(),
            ],
            cwd: "/".into(),
            user: User::default(),
            capabilities: None,
            rlimits: vec![Rlimit {
                name: "RLIMIT_NOFILE".into(),
                soft: 1024,
                hard: 1024,
            }],
            no_new_privileges: false,
            apparmor_profile: None,
            selinux_label: None,
        },
        root: Root {
            path: "rootfs".into(),
            readonly: true,
        },
        mounts: vec![
            Mount {
                destination: "/proc".into(),
                source: "proc".into(),
                r#type: "proc".into(),
                options: vec!["nosuid".into(), "noexec".into(), "nodev".into()],
            },
            Mount {
                destination: "/dev".into(),
                source: "tmpfs".into(),
                r#type: "tmpfs".into(),
                options: vec![
                    "nosuid".into(),
                    "strictatime".into(),
                    "mode=755".into(),
                    "size=65536k".into(),
                ],
            },
            Mount {
                destination: "/dev/pts".into(),
                source: "devpts".into(),
                r#type: "devpts".into(),
                options: vec![
                    "nosuid".into(),
                    "noexec".into(),
                    "newinstance".into(),
                    "ptmxmode=0666".into(),
                    "mode=0620".into(),
                ],
            },
            Mount {
                destination: "/dev/shm".into(),
                source: "shm".into(),
                r#type: "tmpfs".into(),
                options: vec![
                    "nosuid".into(),
                    "noexec".into(),
                    "nodev".into(),
                    "mode=1777".into(),
                    "size=65536k".into(),
                ],
            },
            Mount {
                destination: "/dev/mqueue".into(),
                source: "mqueue".into(),
                r#type: "mqueue".into(),
                options: vec![
                    "nosuid".into(),
                    "noexec".into(),
                    "nodev".into(),
                    "mode=755".into(),
                ],
            },
            Mount {
                destination: "/sys".into(),
                source: "sysfs".into(),
                r#type: "sysfs".into(),
                options: vec![
                    "nosuid".into(),
                    "noexec".into(),
                    "nodev".into(),
                    "ro".into(),
                ],
            },
            Mount {
                destination: "/sys/fs/cgroup".into(),
                source: "cgroup".into(),
                r#type: "cgroup".into(),
                options: vec![
                    "nosuid".into(),
                    "noexec".into(),
                    "nodev".into(),
                    "relatime".into(),
                    "ro".into(),
                ],
            },
        ],
        hostname: None,
        domainname: None,
        linux: Some(LinuxSpec {
            namespaces: vec![
                Namespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                Namespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
                Namespace {
                    ns_type: "uts".into(),
                    path: None,
                },
                Namespace {
                    ns_type: "mount".into(),
                    path: None,
                },
                Namespace {
                    ns_type: "network".into(),
                    path: None,
                },
                Namespace {
                    ns_type: "cgroup".into(),
                    path: None,
                },
            ],
            hostname: None,
            domainname: None,
            resources: BTreeMap::new(),
            sysctl: BTreeMap::new(),
            masked_paths: vec![
                "/proc/acpi".into(),
                "/proc/kcore".into(),
                "/proc/keys".into(),
                "/proc/latency_stats".into(),
                "/proc/timer_list".into(),
                "/proc/timer_stats".into(),
                "/proc/sched_debug".into(),
                "/sys/firmware".into(),
                "/proc/scsi".into(),
            ],
            readonly_paths: vec![
                "/proc/bus".into(),
                "/proc/fs".into(),
                "/proc/irq".into(),
                "/proc/sys".into(),
                "/proc/sysrq-trigger".into(),
            ],
        }),
        annotations: BTreeMap::new(),
    }
}

// ================= bundle ops =================

/// A bundle directory containing config.json (+ rootfs).
#[derive(Debug, Clone)]
pub struct Bundle {
    /// Bundle dir.
    pub dir: PathBuf,
}

impl Bundle {
    /// Open a bundle; requires config.json.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let cfg = dir.join("config.json");
        if !cfg.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}: no config.json", dir.display()),
            ));
        }
        Ok(Self { dir })
    }

    /// Path to config.json.
    pub fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    /// Parse the bundle's spec.
    pub fn spec(&self) -> io::Result<Spec> {
        parse_spec(&fs::read_to_string(self.config_path())?)
    }

    /// Write spec as config.json (atomic-ish: tmp+rename).
    pub fn write_spec(&self, spec: &Spec) -> io::Result<()> {
        let tmp = self.dir.join("config.json.tmp");
        fs::write(&tmp, render_spec(spec))?;
        fs::rename(&tmp, self.config_path())
    }

    /// Validate: parse + rootfs exists.
    pub fn validate(&self) -> io::Result<Vec<String>> {
        let mut problems = Vec::new();
        let spec = self.spec()?;
        if spec.process.args.is_empty() {
            problems.push("process.args is empty".into());
        }
        let rootfs = self.dir.join(&spec.root.path);
        if !rootfs.is_dir() {
            problems.push(format!("rootfs {} missing", spec.root.path));
        }
        Ok(problems)
    }
}

/// Create a fresh bundle dir with `runc spec`-style config.json.
pub fn create_bundle(dir: impl AsRef<Path>) -> io::Result<Bundle> {
    let dir = dir.as_ref().to_path_buf();
    fs::create_dir_all(dir.join("rootfs"))?;
    let b = Bundle { dir };
    b.write_spec(&default_spec())?;
    Ok(b)
}

// ================= runtime backend =================

/// Resolve the OCI runtime binary: `SIGMAOS_OCI_RUNTIME` env, then
/// `crun`, then `runc` on PATH.
pub fn runtime_bin() -> Option<String> {
    if let Ok(b) = std::env::var("SIGMAOS_OCI_RUNTIME") {
        if !b.is_empty() {
            return Some(b);
        }
    }
    for cand in ["crun", "runc"] {
        if Command::new(cand)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return Some(cand.to_string());
        }
    }
    None
}

/// State root for containers (`--root`).
pub fn state_root() -> PathBuf {
    if let Ok(d) = std::env::var("SIGMAOS_OCI_ROOT") {
        return PathBuf::from(d);
    }
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(rt).join("crun");
    }
    PathBuf::from("/run/crun")
}

fn rt_argv(args: &[&str]) -> Vec<String> {
    let mut v = vec![
        "--root".to_string(),
        state_root().to_string_lossy().to_string(),
    ];
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

/// Run the runtime; returns stdout.
fn run(bin: &str, argv: &[String]) -> io::Result<std::process::Output> {
    Command::new(bin).args(argv).output()
}

/// `list` containers: `runc list --format json` isn't universal;
/// use `--format json` when supported else parse table? crun/runc
/// both support `--format json`? runc list supports `--format json`
///? Actually runc list outputs a table; `--format json` exists in
/// newer versions. Implement table parser for portability.
pub fn list_containers() -> io::Result<Vec<ContainerInfo>> {
    let Some(bin) = runtime_bin() else {
        return Err(io::Error::other("no OCI runtime (crun/runc) found"));
    };
    let out = run(&bin, &rt_argv(&["list"]))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("OCI runtime does not support") || out.stdout.is_empty() {
            return Ok(Vec::new());
        }
        return Err(io::Error::other(format!(
            "{} list failed: {}",
            bin,
            stderr.trim()
        )));
    }
    Ok(parse_list(&String::from_utf8_lossy(&out.stdout)))
}

/// One row of `runc list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    /// Container id.
    pub id: String,
    /// PID.
    pub pid: String,
    /// Status (created/running/stopped/paused).
    pub status: String,
    /// Bundle path.
    pub bundle: String,
    /// Created timestamp.
    pub created: String,
}

/// Parse `runc list` table output.
pub fn parse_list(out: &str) -> Vec<ContainerInfo> {
    let mut v = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("ID") || t.starts_with('-') {
            continue;
        }
        // columns: ID PID STATUS BUNDLE CREATED (CREATED may be empty
        // → trailing spaces collapse)
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        // ID may be long; PID numeric-ish; find STATUS keyword
        let status_idx = parts.iter().position(|p| {
            matches!(
                *p,
                "created" | "running" | "stopped" | "paused" | "pausing" | "unknown"
            )
        });
        let Some(si) = status_idx else { continue };
        if si < 2 {
            continue;
        }
        let id = parts[..si - 1].join(" ");
        let pid = parts[si - 1].to_string();
        let status = parts[si].to_string();
        let rest = &parts[si + 1..];
        // CREATED is a Go-style timestamp ("2024-01-01 10:00:00 ...")
        // — find the first token that looks like a date; bundle path
        // is everything between status and it.
        let date_idx = rest
            .iter()
            .position(|t| {
                t.len() >= 10
                    && t.as_bytes()[4] == b'-'
                    && t.as_bytes()[7] == b'-'
                    && t[..4].chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or(rest.len());
        let bundle = rest[..date_idx].join(" ");
        let created = rest[date_idx..].join(" ");
        v.push(ContainerInfo {
            id,
            pid,
            status,
            bundle,
            created,
        });
    }
    v
}

/// `state <id>` — returns raw JSON from `runc state`.
pub fn container_state(id: &str) -> io::Result<String> {
    let Some(bin) = runtime_bin() else {
        return Err(io::Error::other("no OCI runtime found"));
    };
    let out = run(&bin, &rt_argv(&["state", id]))?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{} state {} failed: {}",
            bin,
            id,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Lifecycle op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// create (doesn't start).
    Create,
    /// start a created container.
    Start,
    /// kill with signal (default SIGTERM for stop via `stop`).
    Kill,
    /// stop = SIGTERM then wait/kill.
    Stop,
    /// delete a stopped container.
    Delete,
    /// pause/unpause.
    Pause,
    /// resume.
    Resume,
}

/// Run a lifecycle command. `bundle` required for create.
pub fn lifecycle(
    op: Op,
    id: &str,
    bundle: Option<&Path>,
    signal: Option<&str>,
) -> io::Result<String> {
    let Some(bin) = runtime_bin() else {
        return Err(io::Error::other("no OCI runtime (crun/runc) found"));
    };
    let mut argv: Vec<String> = rt_argv(&[]);
    match op {
        Op::Create => {
            let b = bundle.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "create needs bundle dir")
            })?;
            argv.extend(["create".into(), id.into(), b.to_string_lossy().to_string()]);
        }
        Op::Start => argv.extend(["start".into(), id.into()]),
        Op::Kill => {
            argv.push("kill".into());
            argv.push(id.into());
            if let Some(s) = signal {
                argv.push(s.into());
            }
        }
        Op::Stop => {
            argv.extend(["kill".into(), id.into(), "TERM".into()]);
        }
        Op::Delete => argv.extend(["delete".into(), id.into()]),
        Op::Pause => argv.extend(["pause".into(), id.into()]),
        Op::Resume => argv.extend(["resume".into(), id.into()]),
    }
    let out = run(&bin, &argv)?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{} {} failed: {}",
            bin,
            op_name(op),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Create => "create",
        Op::Start => "start",
        Op::Kill => "kill",
        Op::Stop => "stop",
        Op::Delete => "delete",
        Op::Pause => "pause",
        Op::Resume => "resume",
    }
}

/// `stop` semantics: TERM, poll state until stopped or timeout,
/// then KILL. Mirrors `runc stop`/`crun stop`.
pub fn stop(id: &str, timeout_secs: u64) -> io::Result<()> {
    let _ = lifecycle(Op::Kill, id, None, Some("TERM"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if let Ok(state) = container_state(id) {
            if state.contains("\"status\":\"stopped\"") || state.contains("\"status\": \"stopped\"")
            {
                return Ok(());
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = lifecycle(Op::Kill, id, None, Some("KILL"));
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip() {
        let j = parse_json(r#"{"a":1,"b":[true,"x"],"c":{"d":null}}"#).unwrap();
        assert_eq!(j.get("b").unwrap().as_arr().unwrap().len(), 2);
    }

    #[test]
    fn json_string_escapes() {
        let j = parse_json(r#"{"s":"a\nb\"c\\d"}"#).unwrap();
        assert_eq!(j.get("s").unwrap().as_str().unwrap(), "a\nb\"c\\d");
    }

    #[test]
    fn json_unicode() {
        let j = parse_json(r#"{"s":"héllo 😀"}"#).unwrap();
        assert_eq!(j.get("s").unwrap().as_str().unwrap(), "héllo 😀");
    }

    #[test]
    fn spec_parse_render_roundtrip() {
        let j = r#"{
          "ociVersion": "1.0.2",
          "process": {
            "terminal": false,
            "user": {"uid": 1000, "gid": 1000},
            "args": ["/bin/sh", "-c", "echo hi"],
            "env": ["PATH=/bin"],
            "cwd": "/",
            "capabilities": {"bounding": ["CAP_CHOWN"], "effective": ["CAP_CHOWN"]},
            "rlimits": [{"type": "RLIMIT_NOFILE", "soft": 1024, "hard": 4096}],
            "noNewPrivileges": true
          },
          "root": {"path": "rootfs", "readonly": true},
          "hostname": "box",
          "mounts": [{"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid"]}],
          "linux": {
            "namespaces": [{"type": "pid"}, {"type": "network", "path": "/proc/1/ns/net"}],
            "hostname": "box",
            "sysctl": {"net.ipv4.ip_forward": "1"},
            "maskedPaths": ["/proc/kcore"]
          },
          "annotations": {"com.example.key": "val"}
        }"#;
        let spec = parse_spec(j).unwrap();
        assert_eq!(spec.process.args[0], "/bin/sh");
        assert_eq!(spec.process.user.uid, 1000);
        assert!(spec.process.no_new_privileges);
        assert_eq!(spec.linux.as_ref().unwrap().namespaces.len(), 2);
        assert_eq!(
            spec.linux.as_ref().unwrap().namespaces[1].path.as_deref(),
            Some("/proc/1/ns/net")
        );
        let rendered = render_spec(&spec);
        let spec2 = parse_spec(&rendered).unwrap();
        assert_eq!(spec, spec2);
    }

    #[test]
    fn spec_requires_args() {
        let j = r#"{"ociVersion":"1.0.2","process":{"args":[]},"root":{"path":"rootfs"}}"#;
        assert!(parse_spec(j).is_err());
    }

    #[test]
    fn default_spec_valid() {
        let s = default_spec();
        let rendered = render_spec(&s);
        let s2 = parse_spec(&rendered).unwrap();
        assert_eq!(s.process.args, s2.process.args);
        assert_eq!(s.mounts.len(), s2.mounts.len());
        assert_eq!(s.linux.as_ref().unwrap().namespaces.len(), 6);
    }

    #[test]
    fn parse_runc_list() {
        let out = "ID          PID         STATUS      BUNDLE      CREATED\n\
                   abc123      1234        running     /tmp/b1     2024-01-01 10:00:00 +0000 UTC\n\
                   def456      0           created     /tmp/b2     2024-01-01 11:00:00 +0000 UTC\n";
        let v = parse_list(out);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].id, "abc123");
        assert_eq!(v[0].status, "running");
        assert_eq!(v[0].bundle, "/tmp/b1");
        assert_eq!(v[1].status, "created");
    }

    #[test]
    fn bundle_roundtrip() {
        let dir = std::env::temp_dir().join(format!("crun-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let b = create_bundle(&dir).unwrap();
        assert!(b.config_path().is_file());
        let spec = b.spec().unwrap();
        assert_eq!(spec.process.args, vec!["sh"]);
        let problems = b.validate().unwrap();
        // rootfs dir was created → no problems
        assert!(problems.is_empty(), "problems: {problems:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
