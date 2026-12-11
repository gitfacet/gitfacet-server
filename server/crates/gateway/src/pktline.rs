//! Git packet lines ("pkt-line"): parsing, writing, rewriting ref advertisements,
//! and reading `want` lines from upload-pack requests.
//!
//! The gateway always speaks protocol v0 with josh: it never forwards the `Git-Protocol`
//! header, and josh `r26.08.28` replies in v0 anyway. A v2 client (git's default) then
//! falls back to v0. Any josh response that is not a v0 advertisement is refused (fail closed),
//! never relayed verbatim.

use std::io::Read;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkt<'a> {
    /// `0000`
    Flush,
    /// `0001` (v2)
    Delim,
    /// `0002` (v2)
    ResponseEnd,
    Data(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PktError {
    Malformed(&'static str),
    /// Josh returned a v2 advertisement: never relayed.
    NotV0,
    /// Josh advertises a capability that allows requesting unadvertised objects: unhardened josh.
    NotHardened(String),
    TooLarge,
    Encoding(String),
}

impl std::fmt::Display for PktError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PktError::Malformed(m) => write!(f, "malformed pkt-line: {m}"),
            PktError::NotV0 => write!(f, "josh advertised protocol v2, expected v0"),
            PktError::NotHardened(c) => write!(
                f,
                "unhardened josh-proxy: advertises \"{c}\" (uploadpack.allowAnySHA1InWant, \
                 allowReachableSHA1InWant, and allowTipSHA1InWant must be false)"
            ),
            PktError::TooLarge => write!(f, "body too large"),
            PktError::Encoding(e) => write!(f, "unreadable body: {e}"),
        }
    }
}

impl std::error::Error for PktError {}

/// Splits a complete pkt-line stream.
pub fn parse(mut buf: &[u8]) -> Result<Vec<Pkt<'_>>, PktError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 4 {
            return Err(PktError::Malformed("truncated length"));
        }
        let len = std::str::from_utf8(&buf[..4])
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .ok_or(PktError::Malformed("non-hex length"))?;
        match len {
            0 => out.push(Pkt::Flush),
            1 => out.push(Pkt::Delim),
            2 => out.push(Pkt::ResponseEnd),
            3 => return Err(PktError::Malformed("length 3")),
            n => {
                if buf.len() < n {
                    return Err(PktError::Malformed("truncated line"));
                }
                out.push(Pkt::Data(&buf[4..n]));
                buf = &buf[n..];
                continue;
            }
        }
        buf = &buf[4..];
    }
    Ok(out)
}

pub fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(format!("{:04x}", data.len() + 4).as_bytes());
    out.extend_from_slice(data);
}

pub fn push_flush(out: &mut Vec<u8>) {
    out.extend_from_slice(b"0000");
}

/// Capabilities indicating an unhardened josh: git advertises them whenever any of the three
/// `uploadpack.*SHA1InWant` settings is true (`allowAnySHA1InWant` enables both).
const UNSAFE_CAPS: &[&str] = &["allow-tip-sha1-in-want", "allow-reachable-sha1-in-want"];

const ZERO_ID: &str = "0000000000000000000000000000000000000000";

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Rewritten advertisement for the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub body: Vec<u8>,
    /// View commit SHA advertised under `refs/heads/<branch>` (`None`: empty view).
    pub tip: Option<String>,
}

/// Rewrites the v0 advertisement of the pinned URL `…@<head><filter>.git`: josh advertises
/// `HEAD` and `refs/heads/_<head>`; the client receives only `HEAD` (symref to
/// `refs/heads/<branch>`) and `refs/heads/<branch>`, with the view commit SHA.
/// All other refs are stripped. Fails closed on v2 advertisements, malformed packets,
/// or unhardened josh capabilities.
pub fn rewrite_advertisement(
    input: &[u8],
    head: &str,
    branch: &str,
) -> Result<Advertisement, PktError> {
    let pkts = parse(input)?;
    let mut it = pkts.into_iter().peekable();
    let mut out = Vec::new();

    // Smart HTTP header: `# service=git-upload-pack` then flush.
    if let Some(Pkt::Data(d)) = it.peek() {
        if d.starts_with(b"# service=") {
            if *d != b"# service=git-upload-pack\n" {
                return Err(PktError::Malformed("unexpected service"));
            }
            push_data(&mut out, d);
            it.next();
            if it.next() != Some(Pkt::Flush) {
                return Err(PktError::Malformed("expected flush after service"));
            }
            push_flush(&mut out);
        }
    }

    let pinned_ref = format!("refs/heads/_{head}");
    let mut caps: Option<String> = None;
    let mut tip: Option<String> = None;
    let mut ended = false;
    for pkt in it.by_ref() {
        let d = match pkt {
            Pkt::Flush => {
                ended = true;
                break;
            }
            Pkt::Data(d) => d,
            _ => return Err(PktError::Malformed("special packet in advertisement")),
        };
        if d.starts_with(b"version ") {
            return Err(PktError::NotV0);
        }
        let line = std::str::from_utf8(d).map_err(|_| PktError::Malformed("non UTF-8"))?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        let (refpart, c) = match line.split_once('\0') {
            Some((r, c)) => (r, Some(c)),
            None => (line, None),
        };
        if let Some(c) = c {
            if caps.is_some() {
                return Err(PktError::Malformed("capabilities advertised twice"));
            }
            caps = Some(c.to_string());
        } else if caps.is_none() {
            return Err(PktError::Malformed("first ref missing capabilities"));
        }
        let (id, name) = refpart
            .split_once(' ')
            .ok_or(PktError::Malformed("ref line"))?;
        if !is_hex40(id) {
            return Err(PktError::Malformed("ref object id"));
        }
        if name == pinned_ref {
            tip = Some(id.to_ascii_lowercase());
        }
    }
    if !ended || it.next().is_some() {
        return Err(PktError::Malformed("end of advertisement"));
    }
    let caps = caps.ok_or(PktError::Malformed("advertisement missing capabilities"))?;
    let mut kept: Vec<&str> = Vec::new();
    for c in caps.split(' ').filter(|c| !c.is_empty()) {
        if UNSAFE_CAPS.contains(&c) {
            return Err(PktError::NotHardened(c.to_string()));
        }
        if !c.starts_with("symref=") {
            kept.push(c);
        }
    }
    match &tip {
        Some(v) => {
            let symref = format!("symref=HEAD:refs/heads/{branch}");
            kept.push(&symref);
            push_data(
                &mut out,
                format!("{v} HEAD\0{}\n", kept.join(" ")).as_bytes(),
            );
            push_data(&mut out, format!("{v} refs/heads/{branch}\n").as_bytes());
        }
        None => push_data(
            &mut out,
            format!("{ZERO_ID} capabilities^{{}}\0{}\n", kept.join(" ")).as_bytes(),
        ),
    }
    push_flush(&mut out);
    Ok(Advertisement { body: out, tip })
}

/// Object request (`POST …/git-upload-pack`) parsed by the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadRequest {
    /// v0: requested object IDs (`want <id>`), lowercased.
    V0 { wants: Vec<String> },
    /// v2 command (`command=…`): refused, gateway only speaks v0.
    V2,
}

pub fn parse_upload_request(body: &[u8]) -> Result<UploadRequest, PktError> {
    let mut wants = Vec::new();
    for pkt in parse(body)? {
        let Pkt::Data(d) = pkt else { continue };
        if d.starts_with(b"command=") {
            return Ok(UploadRequest::V2);
        }
        if let Some(rest) = d.strip_prefix(b"want ") {
            let id = rest
                .get(..40)
                .and_then(|s| std::str::from_utf8(s).ok())
                .filter(|s| is_hex40(s))
                .ok_or(PktError::Malformed("want line"))?;
            let id = id.to_ascii_lowercase();
            if !wants.contains(&id) {
                wants.push(id);
            }
        }
    }
    Ok(UploadRequest::V0 { wants })
}

/// Decodes a body according to its `Content-Encoding` (none, `gzip`), up to `limit`.
pub fn decode_body(body: &[u8], encoding: Option<&str>, limit: usize) -> Result<Vec<u8>, PktError> {
    match encoding.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("identity") => {
            if body.len() > limit {
                return Err(PktError::TooLarge);
            }
            Ok(body.to_vec())
        }
        Some("gzip") | Some("x-gzip") => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(body)
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| PktError::Encoding(e.to_string()))?;
            if out.len() > limit {
                return Err(PktError::TooLarge);
            }
            Ok(out)
        }
        Some(other) => Err(PktError::Encoding(format!(
            "unsupported Content-Encoding: {other}"
        ))),
    }
}

// ---- Push (receive-pack).

/// Capabilities advertised for push. Neither `push-options`, `atomic`, nor `push-cert`:
/// the gateway never forwards push options to josh.
pub const RECEIVE_CAPS: &str =
    "report-status delete-refs side-band-64k quiet ofs-delta agent=git-acl";

/// v0 advertisement for `info/refs?service=git-receive-pack`: only `refs/heads/<branch>`,
/// at the identity's view commit SHA (`None`: empty view).
pub fn build_receive_advertisement(branch: &str, tip: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    push_data(&mut out, b"# service=git-receive-pack\n");
    push_flush(&mut out);
    match tip {
        Some(v) => push_data(
            &mut out,
            format!("{v} refs/heads/{branch}\0{RECEIVE_CAPS}\n").as_bytes(),
        ),
        None => push_data(
            &mut out,
            format!("{ZERO_ID} capabilities^{{}}\0{RECEIVE_CAPS}\n").as_bytes(),
        ),
    }
    push_flush(&mut out);
    out
}

/// A reference update command: `<old> <new> <ref>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefCommand {
    pub old: String,
    pub new: String,
    pub name: String,
}

impl RefCommand {
    pub fn is_delete(&self) -> bool {
        self.new == ZERO_ID
    }
}

/// Push request (`POST …/git-receive-pack`) parsed by the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveRequest<'a> {
    pub commands: Vec<RefCommand>,
    /// Capabilities requested by the client (on the first command).
    pub caps: Vec<String>,
    /// True if the client sent push options (never advertised: refused).
    pub push_options: bool,
    /// True if the client sent `shallow` lines (shallow clone).
    pub shallow: bool,
    /// Packfile following the commands (empty for a deletion).
    pub pack: &'a [u8],
}

impl ReceiveRequest<'_> {
    pub fn has_cap(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }
}

/// Reads one pkt-line from the start of `buf`: `(packet, remainder)`.
fn next_pkt(buf: &[u8]) -> Result<(Pkt<'_>, &[u8]), PktError> {
    if buf.len() < 4 {
        return Err(PktError::Malformed("truncated length"));
    }
    let len = std::str::from_utf8(&buf[..4])
        .ok()
        .and_then(|s| usize::from_str_radix(s, 16).ok())
        .ok_or(PktError::Malformed("non-hex length"))?;
    match len {
        0 => Ok((Pkt::Flush, &buf[4..])),
        1 => Ok((Pkt::Delim, &buf[4..])),
        2 => Ok((Pkt::ResponseEnd, &buf[4..])),
        3 => Err(PktError::Malformed("length 3")),
        n if buf.len() < n => Err(PktError::Malformed("truncated line")),
        n => Ok((Pkt::Data(&buf[4..n]), &buf[n..])),
    }
}

/// Parses a push request: commands up to the first flush, optional push options, then raw pack.
pub fn parse_receive_request(body: &[u8]) -> Result<ReceiveRequest<'_>, PktError> {
    let mut rest = body;
    let mut commands = Vec::new();
    let mut caps: Vec<String> = Vec::new();
    let mut shallow = false;
    loop {
        let (pkt, r) = next_pkt(rest)?;
        rest = r;
        let d = match pkt {
            Pkt::Flush => break,
            Pkt::Data(d) => d,
            _ => return Err(PktError::Malformed("special packet in commands")),
        };
        let line = std::str::from_utf8(d).map_err(|_| PktError::Malformed("non UTF-8"))?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        if let Some(id) = line.strip_prefix("shallow ") {
            if !is_hex40(id) {
                return Err(PktError::Malformed("shallow line"));
            }
            shallow = true;
            continue;
        }
        if line.starts_with("push-cert") {
            return Err(PktError::Malformed("push certificate not supported"));
        }
        let (cmd, c) = match line.split_once('\0') {
            Some((cmd, c)) => (cmd, Some(c)),
            None => (line, None),
        };
        if let Some(c) = c {
            if !commands.is_empty() {
                return Err(PktError::Malformed("capabilities after first command"));
            }
            caps = c
                .split(' ')
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect();
        }
        let mut parts = cmd.splitn(3, ' ');
        let (old, new, name) = match (parts.next(), parts.next(), parts.next()) {
            (Some(o), Some(n), Some(r)) if is_hex40(o) && is_hex40(n) && !r.is_empty() => (o, n, r),
            _ => return Err(PktError::Malformed("ref update command")),
        };
        commands.push(RefCommand {
            old: old.to_ascii_lowercase(),
            new: new.to_ascii_lowercase(),
            name: name.to_string(),
        });
    }
    if commands.is_empty() {
        return Err(PktError::Malformed("no commands"));
    }
    let push_options = caps.iter().any(|c| c == "push-options");
    if push_options {
        // Push options follow commands until the next flush; never read or forwarded.
        loop {
            let (pkt, r) = next_pkt(rest)?;
            rest = r;
            if pkt == Pkt::Flush {
                break;
            }
        }
    }
    Ok(ReceiveRequest {
        commands,
        caps,
        push_options,
        shallow,
        pack: rest,
    })
}

/// Maximum data payload in a side-band packet (side-band-64k).
const SIDEBAND_MAX: usize = 65520 - 5;

/// Push response for the client: messages (band 2) then `unpack ok` and per-ref `ok`/`ng`
/// status report (band 1) if the client requested `side-band-64k`; otherwise status report
/// alone (messages cannot be sent).
pub fn receive_result(
    sideband: bool,
    report_status: bool,
    messages: &[String],
    refs: &[(String, Result<(), String>)],
) -> Vec<u8> {
    let mut status = Vec::new();
    if report_status {
        push_data(&mut status, b"unpack ok\n");
        for (name, r) in refs {
            let line = match r {
                Ok(()) => format!("ok {name}\n"),
                Err(why) => format!("ng {name} {why}\n"),
            };
            push_data(&mut status, line.as_bytes());
        }
        push_flush(&mut status);
    }
    if !sideband {
        return status;
    }
    let mut out = Vec::new();
    for m in messages {
        let mut d = vec![2u8];
        d.extend_from_slice(m.as_bytes());
        d.push(b'\n');
        for chunk in d[1..].chunks(SIDEBAND_MAX) {
            let mut p = vec![2u8];
            p.extend_from_slice(chunk);
            push_data(&mut out, &p);
        }
    }
    for chunk in status.chunks(SIDEBAND_MAX) {
        let mut p = vec![1u8];
        p.extend_from_slice(chunk);
        push_data(&mut out, &p);
    }
    push_flush(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "b60c6105f24a0327f5dbdc3d691a901c59ca38ed";
    const V: &str = "efd43491cd81dd370ec063bda4aa24830201be8b";
    const CAPS: &str =
        "multi_ack thin-pack side-band side-band-64k ofs-delta shallow deepen-since \
        deepen-not deepen-relative no-progress include-tag multi_ack_detailed no-done \
        object-format=sha1 agent=git/2.50.0-Linux";

    fn pkts(lines: &[Option<&str>]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in lines {
            match l {
                Some(s) => push_data(&mut out, s.as_bytes()),
                None => push_flush(&mut out),
            }
        }
        out
    }

    /// Real v0 advertisement from hardened josh r26.08.28 on `…@<H><filter>.git`.
    fn josh_pinned(extra_caps: &str, extra_refs: &[&str]) -> Vec<u8> {
        let first = format!("{V} HEAD\0{CAPS}{extra_caps} symref=HEAD:refs/heads/_{H}\n");
        let pinned = format!("{V} refs/heads/_{H}\n");
        let mut lines = vec![
            Some("# service=git-upload-pack\n"),
            None,
            Some(first.as_str()),
            Some(pinned.as_str()),
        ];
        lines.extend(extra_refs.iter().map(|r| Some(*r)));
        lines.push(None);
        pkts(&lines)
    }

    fn refs_of(body: &[u8]) -> Vec<String> {
        parse(body)
            .unwrap()
            .into_iter()
            .filter_map(|p| match p {
                Pkt::Data(d) => Some(String::from_utf8(d.to_vec()).unwrap()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn parse_round_trip() {
        let b = pkts(&[Some("a\n"), None, Some("bc")]);
        assert_eq!(b, b"0006a\n00000006bc");
        assert_eq!(
            parse(&b).unwrap(),
            vec![Pkt::Data(b"a\n"), Pkt::Flush, Pkt::Data(b"bc")]
        );
        assert!(parse(b"00").is_err());
        assert!(parse(b"zzzz").is_err());
        assert!(parse(b"0009abc").is_err());
        assert!(parse(b"0003").is_err());
    }

    #[test]
    fn advertisement_v0_only_branch_under_its_name() {
        let tag = format!("{H} refs/tags/v1\n");
        let other = format!("{V} refs/heads/brouillon\n");
        let a = rewrite_advertisement(&josh_pinned("", &[&tag, &other]), H, "main").unwrap();
        assert_eq!(a.tip.as_deref(), Some(V));
        let lines = refs_of(&a.body);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "# service=git-upload-pack\n");
        assert_eq!(
            lines[1],
            format!("{V} HEAD\0{CAPS} symref=HEAD:refs/heads/main\n")
        );
        assert_eq!(lines[2], format!("{V} refs/heads/main\n"));
        let s = String::from_utf8_lossy(&a.body);
        assert!(!s.contains(&format!("_{H}")));
        assert!(!s.contains("refs/tags") && !s.contains("brouillon"));
        assert!(a.body.ends_with(b"0000"));
    }

    #[test]
    fn advertisement_without_service_header() {
        let first = format!("{V} HEAD\0{CAPS} symref=HEAD:refs/heads/_{H}\n");
        let pinned = format!("{V} refs/heads/_{H}\n");
        let b = pkts(&[Some(&first), Some(&pinned), None]);
        let a = rewrite_advertisement(&b, H, "prod").unwrap();
        let lines = refs_of(&a.body);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(" symref=HEAD:refs/heads/prod\n"));
        assert_eq!(lines[1], format!("{V} refs/heads/prod\n"));
    }

    #[test]
    fn advertisement_ignores_other_pins() {
        // A ref pinned to another commit is never advertised.
        let other = "1111111111111111111111111111111111111111";
        let first = format!("{V} HEAD\0{CAPS}\n");
        let wrong = format!("{V} refs/heads/_{other}\n");
        let b = pkts(&[
            Some("# service=git-upload-pack\n"),
            None,
            Some(&first),
            Some(&wrong),
            None,
        ]);
        let a = rewrite_advertisement(&b, H, "main").unwrap();
        assert_eq!(a.tip, None);
        let lines = refs_of(&a.body);
        assert_eq!(lines[1], format!("{ZERO_ID} capabilities^{{}}\0{CAPS}\n"));
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn advertisement_empty_view() {
        let first = format!("{ZERO_ID} capabilities^{{}}\0{CAPS}\n");
        let b = pkts(&[
            Some("# service=git-upload-pack\n"),
            None,
            Some(&first),
            None,
        ]);
        let a = rewrite_advertisement(&b, H, "main").unwrap();
        assert_eq!(a.tip, None);
        assert_eq!(refs_of(&a.body)[1], first);
    }

    #[test]
    fn advertisement_refuses_unhardened_josh() {
        for cap in ["allow-tip-sha1-in-want", "allow-reachable-sha1-in-want"] {
            let err = rewrite_advertisement(&josh_pinned(&format!(" {cap}"), &[]), H, "main")
                .unwrap_err();
            assert_eq!(err, PktError::NotHardened(cap.to_string()));
        }
    }

    #[test]
    fn advertisement_refuses_v2_and_garbage() {
        let v2 = pkts(&[
            Some("# service=git-upload-pack\n"),
            None,
            Some("version 2\n"),
            Some("ls-refs=unborn\n"),
            Some("fetch=shallow wait-for-done\n"),
            None,
        ]);
        assert_eq!(rewrite_advertisement(&v2, H, "main"), Err(PktError::NotV0));
        let v2_bare = pkts(&[Some("version 2\n"), Some("ls-refs\n"), None]);
        assert_eq!(
            rewrite_advertisement(&v2_bare, H, "main"),
            Err(PktError::NotV0)
        );
        let mut truncated = josh_pinned("", &[]);
        truncated.truncate(truncated.len() - 4);
        assert!(rewrite_advertisement(&truncated, H, "main").is_err());
        assert!(rewrite_advertisement(b"not pkt", H, "main").is_err());
        let receive = pkts(&[Some("# service=git-receive-pack\n"), None, None]);
        assert!(rewrite_advertisement(&receive, H, "main").is_err());
    }

    fn upload_v0(wants: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, w) in wants.iter().enumerate() {
            let line = if i == 0 {
                format!("want {w} multi_ack_detailed side-band-64k thin-pack ofs-delta agent=git/2.55.0\n")
            } else {
                format!("want {w}\n")
            };
            push_data(&mut out, line.as_bytes());
        }
        push_data(&mut out, b"deepen 1\n");
        push_flush(&mut out);
        push_data(&mut out, format!("have {H}\n").as_bytes());
        push_data(&mut out, b"done\n");
        out
    }

    #[test]
    fn upload_request_wants_v0() {
        let up = V.to_ascii_uppercase();
        let b = upload_v0(&[V, H, &up]);
        assert_eq!(
            parse_upload_request(&b).unwrap(),
            UploadRequest::V0 {
                wants: vec![V.to_string(), H.to_string()]
            }
        );
        let mut bad = Vec::new();
        push_data(&mut bad, b"want 1234\n");
        assert!(parse_upload_request(&bad).is_err());
    }

    #[test]
    fn upload_request_v2_detected() {
        // What a v2 client would send (ls-refs with ref-prefix): never relayed.
        let mut b = Vec::new();
        push_data(&mut b, b"command=ls-refs\n");
        push_data(&mut b, b"agent=git/2.55.0\n");
        b.extend_from_slice(b"0001");
        push_data(&mut b, b"peel\n");
        push_data(&mut b, b"symrefs\n");
        push_data(&mut b, b"ref-prefix HEAD\n");
        push_data(&mut b, b"ref-prefix refs/heads/\n");
        push_flush(&mut b);
        assert_eq!(parse_upload_request(&b).unwrap(), UploadRequest::V2);
    }

    #[test]
    fn gzip_request_body() {
        use flate2::write::GzEncoder;
        use std::io::Write;
        let plain = upload_v0(&[V]);
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&plain).unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(decode_body(&gz, Some("gzip"), 1 << 20).unwrap(), plain);
        assert_eq!(decode_body(&plain, None, 1 << 20).unwrap(), plain);
        assert_eq!(decode_body(&gz, Some("gzip"), 10), Err(PktError::TooLarge));
        assert!(decode_body(&plain, Some("gzip"), 1 << 20).is_err());
        assert!(decode_body(&plain, Some("br"), 1 << 20).is_err());
        assert_eq!(decode_body(&plain, None, 3), Err(PktError::TooLarge));
    }

    // ---- Push.

    const O: &str = "1111111111111111111111111111111111111111";
    const N: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn receive_advertisement_has_only_the_branch_and_no_push_options() {
        let adv = build_receive_advertisement("main", Some(V));
        let lines = refs_of(&adv);
        assert_eq!(lines[0], "# service=git-receive-pack\n");
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with(&format!("{V} refs/heads/main\0")));
        assert!(lines[1].contains("report-status"));
        assert!(lines[1].contains("side-band-64k"));
        assert!(!lines[1].contains("push-options"));
        assert!(!lines[1].contains("atomic"));
        let empty = refs_of(&build_receive_advertisement("main", None));
        assert!(empty[1].starts_with(&format!("{ZERO_ID} capabilities^{{}}\0")));
    }

    #[test]
    fn receive_request_commands_caps_and_pack() {
        let first = format!("{O} {N} refs/heads/main\0report-status side-band-64k agent=git/2\n");
        let mut body = pkts(&[Some(&first), None]);
        body.extend_from_slice(b"PACK\x00\x00\x00\x02rest");
        let r = parse_receive_request(&body).unwrap();
        assert_eq!(
            r.commands,
            vec![RefCommand {
                old: O.into(),
                new: N.into(),
                name: "refs/heads/main".into()
            }]
        );
        assert!(r.has_cap("side-band-64k") && r.has_cap("report-status"));
        assert!(!r.push_options && !r.shallow);
        assert_eq!(r.pack, b"PACK\x00\x00\x00\x02rest");

        // Two commands, including a deletion; no packfile.
        let first = format!("{O} {N} refs/heads/main\0report-status\n");
        let second = format!("{O} {ZERO_ID} refs/heads/essai\n");
        let body = pkts(&[Some(&first), Some(&second), None]);
        let r = parse_receive_request(&body).unwrap();
        assert_eq!(r.commands.len(), 2);
        assert!(r.commands[1].is_delete());
        assert!(r.pack.is_empty());
    }

    #[test]
    fn receive_request_push_options_are_detected_and_skipped() {
        let first = format!("{O} {N} refs/heads/main\0report-status push-options\n");
        let mut body = pkts(&[
            Some(&first),
            None,
            Some("force\n"),
            Some("base=main\n"),
            None,
        ]);
        body.extend_from_slice(b"PACK");
        let r = parse_receive_request(&body).unwrap();
        assert!(r.push_options);
        assert_eq!(r.pack, b"PACK");
    }

    #[test]
    fn receive_request_malformed() {
        assert!(parse_receive_request(b"").is_err());
        assert!(parse_receive_request(b"0000").is_err());
        assert!(parse_receive_request(&pkts(&[Some("bonjour\n"), None])).is_err());
        let bad = format!("{O} {N}\0report-status\n");
        assert!(parse_receive_request(&pkts(&[Some(&bad), None])).is_err());
        let shallow = format!("shallow {O}\n");
        let cmd = format!("{O} {N} refs/heads/main\0report-status\n");
        let body = pkts(&[Some(&shallow), Some(&cmd), None]);
        assert!(parse_receive_request(&body).unwrap().shallow);
    }

    #[test]
    fn receive_result_with_and_without_sideband() {
        let refs = vec![(
            "refs/heads/main".to_string(),
            Err("denied by git-acl".to_string()),
        )];
        let msgs = vec![
            "git-acl: denied: dev/x: unauthorized: write not allowed on this path".to_string(),
        ];
        let plain = receive_result(false, true, &msgs, &refs);
        assert_eq!(
            refs_of(&plain),
            vec!["unpack ok\n", "ng refs/heads/main denied by git-acl\n"]
        );
        let sb = receive_result(true, true, &msgs, &refs);
        let p = parse(&sb).unwrap();
        assert_eq!(p.last(), Some(&Pkt::Flush));
        let Pkt::Data(m) = p[0] else { panic!() };
        assert_eq!(m[0], 2);
        assert_eq!(&m[1..], format!("{}\n", msgs[0]).as_bytes());
        let Pkt::Data(st) = p[1] else { panic!() };
        assert_eq!(st[0], 1);
        assert_eq!(refs_of(&st[1..]), refs_of(&plain));
        let ok = receive_result(true, true, &[], &[("refs/heads/main".into(), Ok(()))]);
        let p = parse(&ok).unwrap();
        let Pkt::Data(st) = p[0] else { panic!() };
        assert_eq!(
            refs_of(&st[1..]),
            vec!["unpack ok\n", "ok refs/heads/main\n"]
        );
    }
}
