//! The address websites see when traffic leaves through this computer, and its country. The node asks a public
//! trace endpoint over its own connection, the same path a proxied request takes; nothing about the jobs is sent.

use std::time::Duration;

use crate::{CoreError, Result};

const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const TRACE_TIMEOUT: Duration = Duration::from_secs(10);
const IP_KEY: &str = "ip";
const COUNTRY_KEY: &str = "loc";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitAddress {
    pub ip: String,
    /// ISO 3166 alpha-2, when the endpoint knows it.
    pub country: Option<String>,
}

pub async fn exit_address() -> Result<ExitAddress> {
    let body = reqwest::Client::builder()
        .timeout(TRACE_TIMEOUT)
        .build()?
        .get(TRACE_URL)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    parse_trace(&body).ok_or_else(|| CoreError::Rejected("the exit address trace had no ip".to_owned()))
}

/// The trace is `key=value` lines.
fn parse_trace(body: &str) -> Option<ExitAddress> {
    let value = |key: &str| {
        body.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };

    Some(ExitAddress {
        ip: value(IP_KEY)?,
        country: value(COUNTRY_KEY).filter(|code| code.len() == 2 && code != "XX"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ip_and_country_from_the_trace() {
        let trace = "fl=1\nh=www.cloudflare.com\nip=203.0.113.7\nts=1\nloc=HU\ntls=TLSv1.3\n";

        assert_eq!(
            parse_trace(trace),
            Some(ExitAddress {
                ip: "203.0.113.7".to_owned(),
                country: Some("HU".to_owned()),
            })
        );
        assert_eq!(parse_trace("loc=HU\n"), None);
        assert_eq!(parse_trace("ip=1.2.3.4\nloc=XX\n").unwrap().country, None);
    }
}
