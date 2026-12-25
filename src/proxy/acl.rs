use crate::config::{AclRule, ListenerConfig};
use http::{HeaderMap, Method};
use ipnet::IpNet;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;

/// Evaluate HAProxy-style ACLs + `use_backend` rules + `default_backend` for a frontend.
/// Returns `Some(backend_name)` if a rule or default_backend matched.
pub fn resolve_frontend_backend<'a>(
    frontend: &'a ListenerConfig,
    method: &Method,
    host: &str,
    path: &str,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> Option<&'a str> {
    if frontend.use_backend_rules.is_empty() && frontend.default_backend.is_none() {
        return None;
    }

    let mut acl_results: HashMap<&str, bool> = HashMap::with_capacity(frontend.acls.len());
    for acl in &frontend.acls {
        let matched = eval_acl(acl, method, host, path, headers, client_ip);
        // Multiple ACL definitions with the same name are OR'd in HAProxy
        let entry = acl_results.entry(acl.name.as_str()).or_insert(false);
        *entry = *entry || matched;
    }

    for rule in &frontend.use_backend_rules {
        if eval_condition(&rule.condition, &acl_results) {
            return Some(rule.backend.as_str());
        }
    }

    frontend
        .default_backend
        .as_deref()
        .filter(|s| !s.is_empty())
}

fn eval_acl(
    acl: &AclRule,
    method: &Method,
    host: &str,
    path: &str,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> bool {
    if acl.values.is_empty() {
        return false;
    }
    let crit = acl.criterion.trim().to_lowercase();
    let host_no_port = host.split(':').next().unwrap_or(host);

    match crit.as_str() {
        "hdr(host)" => match_eq(&acl.values, host_no_port, acl.ignore_case),
        "hdr_end(host)" => match_end(&acl.values, host_no_port, acl.ignore_case),
        "hdr_beg(host)" => match_beg(&acl.values, host_no_port, acl.ignore_case),
        "hdr_sub(host)" => match_sub(&acl.values, host_no_port, acl.ignore_case),
        "hdr_reg(host)" => match_reg(&acl.values, host_no_port, acl.ignore_case),
        "path" => match_eq(&acl.values, path, acl.ignore_case),
        "path_beg" => match_beg(&acl.values, path, acl.ignore_case),
        "path_end" => match_end(&acl.values, path, acl.ignore_case),
        "path_sub" => match_sub(&acl.values, path, acl.ignore_case),
        "path_reg" => match_reg(&acl.values, path, acl.ignore_case),
        "method" => match_eq(&acl.values, method.as_str(), true),
        "src" => acl.values.iter().any(|v| {
            let v = v.trim();
            if let Ok(net) = v.parse::<IpNet>() {
                net.contains(&client_ip)
            } else if let Ok(ip) = v.parse::<IpAddr>() {
                ip == client_ip
            } else {
                false
            }
        }),
        other => {
            // Support generic header criteria: hdr(x-custom), hdr_beg(...), etc.
            if let Some(name) = extract_hdr_name(other, "hdr(") {
                let val = header_str(headers, name);
                match_eq(&acl.values, val, acl.ignore_case)
            } else if let Some(name) = extract_hdr_name(other, "hdr_beg(") {
                let val = header_str(headers, name);
                match_beg(&acl.values, val, acl.ignore_case)
            } else if let Some(name) = extract_hdr_name(other, "hdr_end(") {
                let val = header_str(headers, name);
                match_end(&acl.values, val, acl.ignore_case)
            } else if let Some(name) = extract_hdr_name(other, "hdr_sub(") {
                let val = header_str(headers, name);
                match_sub(&acl.values, val, acl.ignore_case)
            } else if let Some(name) = extract_hdr_name(other, "hdr_reg(") {
                let val = header_str(headers, name);
                match_reg(&acl.values, val, acl.ignore_case)
            } else {
                false
            }
        }
    }
}

fn extract_hdr_name<'a>(crit: &'a str, prefix: &str) -> Option<&'a str> {
    crit.strip_prefix(prefix).and_then(|s| s.strip_suffix(')'))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn match_eq(values: &[String], target: &str, icase: bool) -> bool {
    if icase {
        let t = target.to_lowercase();
        values.iter().any(|v| v.trim().to_lowercase() == t)
    } else {
        values.iter().any(|v| v.trim() == target)
    }
}

fn match_beg(values: &[String], target: &str, icase: bool) -> bool {
    if icase {
        let t = target.to_lowercase();
        values.iter().any(|v| t.starts_with(&v.trim().to_lowercase()))
    } else {
        values.iter().any(|v| target.starts_with(v.trim()))
    }
}

fn match_end(values: &[String], target: &str, icase: bool) -> bool {
    if icase {
        let t = target.to_lowercase();
        values.iter().any(|v| t.ends_with(&v.trim().to_lowercase()))
    } else {
        values.iter().any(|v| target.ends_with(v.trim()))
    }
}

fn match_sub(values: &[String], target: &str, icase: bool) -> bool {
    if icase {
        let t = target.to_lowercase();
        values.iter().any(|v| t.contains(&v.trim().to_lowercase()))
    } else {
        values.iter().any(|v| target.contains(v.trim()))
    }
}

fn match_reg(values: &[String], target: &str, icase: bool) -> bool {
    values.iter().any(|v| {
        let pat = if icase {
            format!("(?i){}", v.trim())
        } else {
            v.trim().to_string()
        };
        Regex::new(&pat).map(|re| re.is_match(target)).unwrap_or(false)
    })
}

/// Evaluate HAProxy-style condition expression:
/// - OR groups separated by `||` or ` or `
/// - AND terms separated by `&&` or whitespace
/// - Negation with leading `!`
fn eval_condition(expr: &str, acls: &HashMap<&str, bool>) -> bool {
    let expr = expr.trim();
    if expr.is_empty() {
        return false;
    }
    // Split on OR (`||` or standalone `or`)
    let normalized = expr.replace(" or ", " || ").replace(" OR ", " || ");
    for or_clause in normalized.split("||") {
        let and_normalized = or_clause.replace("&&", " ").replace(" AND ", " ");
        let terms: Vec<&str> = and_normalized.split_whitespace().collect();
        if terms.is_empty() {
            continue;
        }
        let all_match = terms.iter().all(|raw| {
            let (negated, name) = if let Some(rest) = raw.strip_prefix('!') {
                (true, rest)
            } else {
                (false, *raw)
            };
            let val = if name == "TRUE" {
                true
            } else if name == "FALSE" {
                false
            } else {
                acls.get(name).copied().unwrap_or(false)
            };
            if negated { !val } else { val }
        });
        if all_match {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ListenerConfig, UseBackendRule};

    fn sample_frontend() -> ListenerConfig {
        ListenerConfig {
            name: "https-fe".into(),
            bind: "0.0.0.0:443".into(),
            protocol: "https".into(),
            mode: "http".into(),
            redirect_to_https: false,
            https_port: 443,
            enable_http2: true,
            enable_http3: false,
            acls: vec![
                AclRule {
                    name: "is_api".into(),
                    criterion: "hdr(host)".into(),
                    values: vec!["api.example.com".into()],
                    ignore_case: true,
                },
                AclRule {
                    name: "is_static".into(),
                    criterion: "path_end".into(),
                    values: vec![".png".into(), ".css".into()],
                    ignore_case: true,
                },
            ],
            use_backend_rules: vec![UseBackendRule {
                backend: "api_pool".into(),
                condition: "is_api && !is_static".into(),
            }],
            default_backend: Some("web_pool".into()),
            request_headers: vec![],
            response_headers: vec![],
            rewrites: vec![],
            allowed_methods: vec![],
        }
    }

    #[test]
    fn acl_routes_api_and_excludes_static() {
        let fe = sample_frontend();
        let headers = HeaderMap::new();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolve_frontend_backend(&fe, &Method::GET, "api.example.com", "/v1/users", &headers, ip),
            Some("api_pool")
        );
        assert_eq!(
            resolve_frontend_backend(&fe, &Method::GET, "api.example.com", "/logo.png", &headers, ip),
            Some("web_pool")
        );
        assert_eq!(
            resolve_frontend_backend(&fe, &Method::GET, "web.example.com", "/", &headers, ip),
            Some("web_pool")
        );
    }
}
