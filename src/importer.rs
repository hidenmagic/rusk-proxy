use crate::config::{
    AclRule, BackendConfig, HeaderRule, HealthcheckConfig, ListenerConfig, RewriteRule,
    ServerConfig, UseBackendRule,
};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct ImportResult {
    pub format: String,
    pub listeners: Vec<ListenerConfig>,
    pub backends: Vec<BackendConfig>,
    pub warnings: Vec<String>,
}

pub fn parse_config(content: &str, format: &str) -> ImportResult {
    let fmt = match format.trim().to_lowercase().as_str() {
        "haproxy" => "haproxy",
        "nginx" => "nginx",
        _ => detect_format(content),
    };
    if fmt == "nginx" {
        parse_nginx(content)
    } else {
        parse_haproxy(content)
    }
}

pub fn detect_format(content: &str) -> &'static str {
    let lower = content.to_lowercase();
    let haproxy_score = ["frontend ", "backend ", "use_backend ", "default_backend ", "\nacl ", "bind "]
        .iter()
        .filter(|k| lower.contains(*k))
        .count();
    let nginx_score = ["server {", "server{", "upstream ", "proxy_pass ", "server_name ", "location "]
        .iter()
        .filter(|k| lower.contains(*k))
        .count();
    if nginx_score > haproxy_score {
        "nginx"
    } else {
        "haproxy"
    }
}

pub fn parse_haproxy(content: &str) -> ImportResult {
    let mut listeners: Vec<ListenerConfig> = Vec::new();
    let mut backends: Vec<BackendConfig> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    #[derive(PartialEq)]
    enum Section {
        None,
        Frontend,
        Backend,
        Listen,
    }

    let mut section = Section::None;
    let mut cur_listener: Option<ListenerConfig> = None;
    let mut cur_backend: Option<BackendConfig> = None;

    let flush = |sec: &mut Section,
                 cl: &mut Option<ListenerConfig>,
                 cb: &mut Option<BackendConfig>,
                 ls: &mut Vec<ListenerConfig>,
                 bs: &mut Vec<BackendConfig>| {
        if let Some(l) = cl.take() {
            ls.push(l);
        }
        if let Some(b) = cb.take() {
            bs.push(b);
        }
        *sec = Section::None;
    };

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let kw = tokens[0].to_lowercase();

        match kw.as_str() {
            "global" | "defaults" | "resolvers" | "peers" => {
                flush(&mut section, &mut cur_listener, &mut cur_backend, &mut listeners, &mut backends);
                continue;
            }
            "frontend" => {
                flush(&mut section, &mut cur_listener, &mut cur_backend, &mut listeners, &mut backends);
                let name = tokens.get(1).copied().unwrap_or("frontend").to_string();
                cur_listener = Some(new_listener(name));
                section = Section::Frontend;
                continue;
            }
            "backend" => {
                flush(&mut section, &mut cur_listener, &mut cur_backend, &mut listeners, &mut backends);
                let name = tokens.get(1).copied().unwrap_or("backend").to_string();
                cur_backend = Some(new_backend(name));
                section = Section::Backend;
                continue;
            }
            "listen" => {
                flush(&mut section, &mut cur_listener, &mut cur_backend, &mut listeners, &mut backends);
                let name = tokens.get(1).copied().unwrap_or("listen").to_string();
                let mut l = new_listener(name.clone());
                l.default_backend = Some(name.clone());
                cur_listener = Some(l);
                cur_backend = Some(new_backend(name));
                section = Section::Listen;
                continue;
            }
            _ => {}
        }

        match section {
            Section::Frontend | Section::Listen => {
                if let Some(ref mut l) = cur_listener {
                    match kw.as_str() {
                        "bind" => {
                            if let Some(addr_tok) = tokens.get(1) {
                                let normalized = normalize_haproxy_bind(addr_tok);
                                l.bind = normalized;
                            }
                            let rest = tokens[1..].join(" ").to_lowercase();
                            if rest.contains("ssl") {
                                l.protocol = "https".to_string();
                                l.enable_http2 = true;
                            }
                            if rest.contains("quic") || rest.contains("h3") {
                                l.enable_http3 = true;
                            }
                        }
                        "mode" => {
                            if let Some(m) = tokens.get(1) {
                                if m.eq_ignore_ascii_case("tcp") {
                                    l.mode = "tcp".to_string();
                                    if l.protocol != "https" {
                                        l.protocol = "tcp".to_string();
                                    }
                                } else {
                                    l.mode = "http".to_string();
                                }
                            }
                        }
                        "redirect" => {
                            let rest = line.to_lowercase();
                            if rest.contains("scheme https") {
                                l.redirect_to_https = true;
                                l.https_port = 443;
                            }
                        }
                        "acl" => {
                            if tokens.len() >= 4 {
                                let acl_name = tokens[1].to_string();
                                let criterion = tokens[2].to_string();
                                let mut idx = 3;
                                let mut ignore_case = false;
                                if tokens.get(idx).map(|s| *s == "-i").unwrap_or(false) {
                                    ignore_case = true;
                                    idx += 1;
                                }
                                let values: Vec<String> =
                                    tokens[idx..].iter().map(|s| s.to_string()).collect();
                                l.acls.push(AclRule {
                                    name: acl_name,
                                    criterion,
                                    values,
                                    ignore_case,
                                });
                            }
                        }
                        "use_backend" => {
                            if tokens.len() >= 4 && tokens[2].eq_ignore_ascii_case("if") {
                                l.use_backend_rules.push(UseBackendRule {
                                    backend: tokens[1].to_string(),
                                    condition: tokens[3..].join(" "),
                                });
                            }
                        }
                        "default_backend" => {
                            if let Some(bn) = tokens.get(1) {
                                l.default_backend = Some(bn.to_string());
                            }
                        }
                        "http-request" => {
                            parse_haproxy_header_rule(&tokens, &mut l.request_headers);
                        }
                        "http-response" => {
                            parse_haproxy_header_rule(&tokens, &mut l.response_headers);
                        }
                        _ => {}
                    }
                }
                if section == Section::Listen {
                    if let Some(ref mut b) = cur_backend {
                        parse_haproxy_backend_directive(&kw, &tokens, b);
                    }
                }
            }
            Section::Backend => {
                if let Some(ref mut b) = cur_backend {
                    parse_haproxy_backend_directive(&kw, &tokens, b);
                }
            }
            Section::None => {}
        }
    }

    flush(&mut section, &mut cur_listener, &mut cur_backend, &mut listeners, &mut backends);

    // Filter out empty backends (e.g., OPNsense/pfSense internal `local_statistics` with no servers)
    let mut dropped_backends: Vec<String> = Vec::new();
    backends.retain(|b| {
        if b.servers.is_empty() {
            warnings.push(format!(
                "Đã bỏ qua backend '{}' vì không có dòng server nào (thường là stats/internal backend).",
                b.name
            ));
            dropped_backends.push(b.name.clone());
            false
        } else {
            true
        }
    });

    if !dropped_backends.is_empty() {
        for l in &mut listeners {
            l.use_backend_rules.retain(|r| {
                if dropped_backends.contains(&r.backend) {
                    warnings.push(format!(
                        "Đã bỏ qua rule use_backend '{}' trong frontend '{}' (backend đã bị bỏ).",
                        r.backend, l.name
                    ));
                    false
                } else {
                    true
                }
            });
            if let Some(ref db) = l.default_backend {
                if dropped_backends.contains(db) {
                    warnings.push(format!(
                        "Đã bỏ default_backend '{}' trong frontend '{}' (backend đã bị bỏ).",
                        db, l.name
                    ));
                    l.default_backend = None;
                }
            }
        }
        // Also drop `listen local_statistics` style empty listeners if they have no rules & no default_backend
        listeners.retain(|l| {
            if dropped_backends.contains(&l.name)
                && l.use_backend_rules.is_empty()
                && l.default_backend.is_none()
            {
                false
            } else {
                true
            }
        });
    }

    if listeners.is_empty() && backends.is_empty() {
        warnings.push("Không tìm thấy block frontend / backend / listen nào hợp lệ trong nội dung HAProxy.".to_string());
    }

    ImportResult {
        format: "haproxy".to_string(),
        listeners,
        backends,
        warnings,
    }
}

fn parse_haproxy_header_rule(tokens: &[&str], out: &mut Vec<HeaderRule>) {
    if tokens.len() < 3 {
        return;
    }
    let sub = tokens[1].to_lowercase();
    if (sub == "set-header" || sub == "add-header") && tokens.len() >= 4 {
        out.push(HeaderRule {
            action: "set".to_string(),
            name: tokens[2].to_string(),
            value: tokens[3..].join(" "),
        });
    } else if sub == "del-header" {
        out.push(HeaderRule {
            action: "del".to_string(),
            name: tokens[2].to_string(),
            value: String::new(),
        });
    }
}

fn parse_haproxy_backend_directive(kw: &str, tokens: &[&str], b: &mut BackendConfig) {
    match kw {
        "balance" => {
            if let Some(alg) = tokens.get(1) {
                b.algorithm = match alg.to_lowercase().as_str() {
                    "leastconn" => "least_conn".to_string(),
                    "weighted" => "weighted".to_string(),
                    _ => "round_robin".to_string(),
                };
            }
        }
        "option" => {
            if tokens.get(1).map(|s| s.eq_ignore_ascii_case("httpchk")).unwrap_or(false) {
                b.healthcheck.enabled = true;
                b.healthcheck.r#type = "http".to_string();
                if let Some(path) = tokens.iter().skip(2).find(|t| t.starts_with('/')) {
                    b.healthcheck.path = path.to_string();
                }
            }
        }
        "server" => {
            if tokens.len() >= 3 {
                let addr = tokens[2];
                let rest = tokens[3..].join(" ").to_lowercase();
                let scheme = if rest.contains("ssl") { "https" } else { "http" };
                let url = if addr.starts_with("http://") || addr.starts_with("https://") {
                    addr.to_string()
                } else {
                    format!("{}://{}", scheme, addr)
                };
                let mut weight = 1u32;
                for i in 3..tokens.len() {
                    if tokens[i].eq_ignore_ascii_case("weight") {
                        if let Some(w) = tokens.get(i + 1).and_then(|v| v.parse::<u32>().ok()) {
                            weight = w.max(1);
                        }
                    }
                }
                b.servers.push(ServerConfig { url, weight, maintenance: false });
            }
        }
        _ => {}
    }
}

fn normalize_haproxy_bind(raw: &str) -> String {
    if let Some(port) = raw.strip_prefix("*:") {
        return format!("0.0.0.0:{}", port);
    }
    if let Some(port) = raw.strip_prefix(':') {
        return format!("0.0.0.0:{}", port);
    }
    raw.to_string()
}

pub fn parse_nginx(content: &str) -> ImportResult {
    let mut warnings: Vec<String> = Vec::new();
    let mut upstreams: HashMap<String, BackendConfig> = HashMap::new();
    let mut backends_order: Vec<String> = Vec::new();
    let mut listeners_map: HashMap<String, ListenerConfig> = HashMap::new();
    let mut listener_order: Vec<String> = Vec::new();

    // Strip # comments
    let cleaned: String = content
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let blocks = extract_blocks(&cleaned);
    let mut auto_pool_idx = 0usize;

    for (header, body) in blocks {
        let h_tokens: Vec<&str> = header.split_whitespace().collect();
        if h_tokens.is_empty() {
            continue;
        }
        if h_tokens[0] == "upstream" && h_tokens.len() >= 2 {
            let name = h_tokens[1].to_string();
            let mut b = new_backend(name.clone());
            for stmt in split_statements(&body) {
                let st: Vec<&str> = stmt.split_whitespace().collect();
                if st.is_empty() {
                    continue;
                }
                match st[0] {
                    "least_conn" => b.algorithm = "least_conn".to_string(),
                    "server" if st.len() >= 2 => {
                        let addr = st[1];
                        let mut weight = 1u32;
                        for tok in &st[2..] {
                            if let Some(w) = tok.strip_prefix("weight=") {
                                if let Ok(v) = w.parse::<u32>() {
                                    weight = v.max(1);
                                }
                            }
                        }
                        let url = if addr.starts_with("http://") || addr.starts_with("https://") {
                            addr.to_string()
                        } else {
                            format!("http://{}", addr)
                        };
                        b.servers.push(ServerConfig { url, weight, maintenance: false });
                    }
                    _ => {}
                }
            }
            if !upstreams.contains_key(&name) {
                backends_order.push(name.clone());
            }
            upstreams.insert(name, b);
        } else if h_tokens[0] == "server" {
            let mut bind = "0.0.0.0:8080".to_string();
            let mut is_ssl = false;
            let mut is_h2 = true;
            let mut is_h3 = false;
            let mut redirect_https = false;
            let mut server_names: Vec<String> = Vec::new();
            let mut req_headers: Vec<HeaderRule> = Vec::new();

            // Parse top-level statements in server {}
            let (top_stmts, locations) = split_server_body(&body);
            for stmt in top_stmts {
                let st: Vec<&str> = stmt.split_whitespace().collect();
                if st.is_empty() {
                    continue;
                }
                match st[0] {
                    "listen" if st.len() >= 2 => {
                        let addr = st[1];
                        let rest = st[2..].join(" ").to_lowercase();
                        if addr.contains(':') {
                            bind = addr.to_string();
                        } else if addr.parse::<u16>().is_ok() {
                            bind = format!("0.0.0.0:{}", addr);
                        }
                        if rest.contains("ssl") {
                            is_ssl = true;
                        }
                        if rest.contains("http2") {
                            is_h2 = true;
                        }
                        if rest.contains("quic") || rest.contains("http3") {
                            is_h3 = true;
                        }
                    }
                    "server_name" => {
                        for n in &st[1..] {
                            if *n != "_" {
                                server_names.push(n.to_string());
                            }
                        }
                    }
                    "return" => {
                        let rest = stmt.to_lowercase();
                        if rest.contains("https://") {
                            redirect_https = true;
                        }
                    }
                    "ssl_certificate" => {
                        warnings.push(format!(
                            "Hãy nạp SSL thủ công hoặc cấu hình Let's Encrypt cho: {} ({})",
                            server_names.join(", "),
                            st.get(1).copied().unwrap_or("")
                        ));
                    }
                    "proxy_set_header" if st.len() >= 3 => {
                        req_headers.push(HeaderRule {
                            action: "set".to_string(),
                            name: st[1].to_string(),
                            value: st[2..].join(" "),
                        });
                    }
                    _ => {}
                }
            }

            let listener_key = bind.clone();
            let listener = listeners_map.entry(listener_key.clone()).or_insert_with(|| {
                let mut l = new_listener(format!("nginx-{}", bind.replace([':', '.'], "_")));
                l.bind = bind.clone();
                l.protocol = if is_ssl { "https" } else { "http" }.to_string();
                l.enable_http2 = is_h2;
                l.enable_http3 = is_h3;
                listener_order.push(listener_key.clone());
                l
            });
            if redirect_https {
                listener.redirect_to_https = true;
                listener.https_port = 443;
            }
            for rh in req_headers {
                listener.request_headers.push(rh);
            }

            let host_acl_name = if !server_names.is_empty() {
                let slug = sanitize_name(&server_names[0]);
                let acl_name = format!("host_{}", slug);
                if !listener.acls.iter().any(|a| a.name == acl_name) {
                    listener.acls.push(AclRule {
                        name: acl_name.clone(),
                        criterion: "hdr(host)".to_string(),
                        values: server_names.clone(),
                        ignore_case: true,
                    });
                }
                Some(acl_name)
            } else {
                None
            };

            for (loc_hdr, loc_body) in locations {
                let loc_tokens: Vec<&str> = loc_hdr.split_whitespace().collect();
                let loc_path = loc_tokens
                    .iter()
                    .skip(1)
                    .find(|t| t.starts_with('/'))
                    .copied()
                    .unwrap_or("/");

                let mut proxy_target: Option<String> = None;
                for stmt in split_statements(&loc_body) {
                    let st: Vec<&str> = stmt.split_whitespace().collect();
                    if st.is_empty() {
                        continue;
                    }
                    match st[0] {
                        "proxy_pass" if st.len() >= 2 => {
                            proxy_target = Some(st[1].trim_end_matches('/').to_string());
                        }
                        "proxy_set_header" if st.len() >= 3 => {
                            let val = st[2..].join(" ");
                            if !val.starts_with('$') {
                                listener.request_headers.push(HeaderRule {
                                    action: "set".to_string(),
                                    name: st[1].to_string(),
                                    value: val,
                                });
                            }
                        }
                        "add_header" if st.len() >= 3 => {
                            listener.response_headers.push(HeaderRule {
                                action: "set".to_string(),
                                name: st[1].to_string(),
                                value: st[2..].join(" ").trim_matches('"').to_string(),
                            });
                        }
                        "rewrite" if st.len() >= 3 => {
                            listener.rewrites.push(RewriteRule {
                                strip_prefix: String::new(),
                                match_regex: st[1].to_string(),
                                replace_with: st[2].to_string(),
                            });
                        }
                        _ => {}
                    }
                }

                let Some(target) = proxy_target else {
                    continue;
                };

                // Match existing upstream name or create a backend pool from direct URL
                let target_no_scheme = target
                    .strip_prefix("http://")
                    .or_else(|| target.strip_prefix("https://"))
                    .unwrap_or(&target);
                let target_host = target_no_scheme.split('/').next().unwrap_or(target_no_scheme);

                let backend_name = if upstreams.contains_key(target_host) {
                    target_host.to_string()
                } else {
                    auto_pool_idx += 1;
                    let pname = format!("nginx_pool_{}", auto_pool_idx);
                    let mut b = new_backend(pname.clone());
                    let url = if target.starts_with("http://") || target.starts_with("https://") {
                        format!(
                            "{}://{}",
                            if target.starts_with("https://") { "https" } else { "http" },
                            target_host
                        )
                    } else {
                        format!("http://{}", target_host)
                    };
                    b.servers.push(ServerConfig { url, weight: 1, maintenance: false });
                    backends_order.push(pname.clone());
                    upstreams.insert(pname.clone(), b);
                    pname
                };

                let mut cond_parts = Vec::new();
                if let Some(ref ha) = host_acl_name {
                    cond_parts.push(ha.clone());
                }
                if loc_path != "/" {
                    let pacl = format!("path_{}", sanitize_name(loc_path));
                    if !listener.acls.iter().any(|a| a.name == pacl) {
                        listener.acls.push(AclRule {
                            name: pacl.clone(),
                            criterion: "path_beg".to_string(),
                            values: vec![loc_path.to_string()],
                            ignore_case: true,
                        });
                    }
                    cond_parts.push(pacl);
                }

                if cond_parts.is_empty() {
                    listener.default_backend = Some(backend_name);
                } else {
                    listener.use_backend_rules.push(UseBackendRule {
                        backend: backend_name,
                        condition: cond_parts.join(" && "),
                    });
                }
            }
        }
    }

    let listeners: Vec<ListenerConfig> = listener_order
        .into_iter()
        .filter_map(|k| listeners_map.remove(&k))
        .collect();
    let backends: Vec<BackendConfig> = backends_order
        .into_iter()
        .filter_map(|k| upstreams.remove(&k))
        .collect();

    if listeners.is_empty() && backends.is_empty() {
        warnings.push("Không tìm thấy block server {} hoặc upstream {} nào trong nội dung Nginx.".to_string());
    }

    ImportResult {
        format: "nginx".to_string(),
        listeners,
        backends,
        warnings,
    }
}

fn extract_blocks(input: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut header_start = 0;
    let mut depth = 0usize;
    let mut cur_header = String::new();
    let mut body_start = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if depth == 0 {
                    cur_header = input[header_start..i].trim().to_string();
                    // If wrapped in http { ... }, recurse into inner body
                    body_start = i + 1;
                }
                depth += 1;
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        let body = input[body_start..i].to_string();
                        if cur_header == "http" {
                            blocks.extend(extract_blocks(&body));
                        } else {
                            blocks.push((cur_header.clone(), body));
                        }
                        header_start = i + 1;
                    }
                }
            }
            b';' if depth == 0 => {
                header_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    blocks
}

fn split_server_body(body: &str) -> (Vec<String>, Vec<(String, String)>) {
    let mut stmts = Vec::new();
    let mut locations = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut start = 0;
    let mut depth = 0usize;
    let mut loc_hdr = String::new();
    let mut loc_start = 0;

    while i < bytes.len() {
        match bytes[i] {
            b';' if depth == 0 => {
                let s = body[start..i].trim();
                if !s.is_empty() {
                    stmts.push(s.to_string());
                }
                start = i + 1;
            }
            b'{' => {
                if depth == 0 {
                    loc_hdr = body[start..i].trim().to_string();
                    loc_start = i + 1;
                }
                depth += 1;
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        locations.push((loc_hdr.clone(), body[loc_start..i].to_string()));
                        start = i + 1;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (stmts, locations)
}

fn split_statements(body: &str) -> Vec<String> {
    body.split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn new_listener(name: String) -> ListenerConfig {
    ListenerConfig {
        name,
        bind: "0.0.0.0:8080".to_string(),
        protocol: "http".to_string(),
        mode: "http".to_string(),
        redirect_to_https: false,
        https_port: 443,
        enable_http2: true,
        enable_http3: false,
        acls: Vec::new(),
        use_backend_rules: Vec::new(),
        default_backend: None,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        rewrites: Vec::new(),
        allowed_methods: Vec::new(),
    }
}

fn new_backend(name: String) -> BackendConfig {
    BackendConfig {
        name,
        algorithm: "round_robin".to_string(),
        servers: Vec::new(),
        healthcheck: HealthcheckConfig::default(),
        sticky_cookie: None,
        max_retries: 0,
        passive_fail_threshold: 3,
        circuit_open_secs: 30,
        send_proxy_protocol: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_haproxy_and_nginx_configs() {
        let hap = "frontend ft\n bind *:443 ssl\n acl is_api hdr(host) -i api.x.com\n use_backend be_api if is_api\nbackend be_api\n balance leastconn\n server s1 10.0.0.2:9000\n";
        let r1 = parse_config(hap, "auto");
        assert_eq!(r1.format, "haproxy");
        assert_eq!(r1.listeners[0].protocol, "https");
        assert_eq!(r1.backends[0].algorithm, "least_conn");

        let ng = "upstream up1 { server 127.0.0.1:8000; }\nserver { listen 80; server_name a.com; location /api/ { proxy_pass http://up1; } }";
        let r2 = parse_config(ng, "auto");
        assert_eq!(r2.format, "nginx");
        assert_eq!(r2.backends[0].name, "up1");
        assert_eq!(r2.listeners[0].use_backend_rules.len(), 1);
    }

    #[test]
    fn skips_empty_haproxy_stats_backends() {
        let hap = "listen local_statistics\n  bind 127.0.0.1:8822\n  mode http\n  stats enable\nfrontend ft_web\n  bind *:443 ssl\n  use_backend local_statistics if TRUE\n  default_backend real_be\nbackend real_be\n  server s1 10.0.0.1:8080\n";
        let r = parse_config(hap, "haproxy");
        assert_eq!(r.backends.len(), 1);
        assert_eq!(r.backends[0].name, "real_be");
        assert!(r.listeners.iter().all(|l| l.name != "local_statistics"));
        assert!(!r.warnings.is_empty());
    }
}
