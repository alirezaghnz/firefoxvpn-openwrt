use crate::serverlist::models::{SelectedServer, ServerListResponse};
const SERVER_LIST_URL: &str = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records";

//Fetch the server list from Mozilla Remote settings
pub fn fetch_server_list() -> Result<ServerListResponse, String> {
    let response = ureq::get(SERVER_LIST_URL)
        .header("Accept", "application/json")
        .call()
        .map_err(|error| format!("Failed to fetch server list: {error}"))?;

    let body = response
        .into_body()
        .read_to_string()
        .map_err(|error| format!("Failed to read server list response {error}"))?;

    serde_json::from_str::<ServerListResponse>(&body)
        .map_err(|error| format!("Failed to parse server list JSON: {error}"))
}

/// Select a usable CONNECT endpoint for the requested country.
pub fn select_server(
    server_list: &ServerListResponse,
    country_code: &str,
) -> Result<SelectedServer, String> {
    let country = server_list
        .data
        .iter()
        .find(|country| country.code.eq_ignore_ascii_case(country_code))
        .ok_or_else(|| format!("Country not found: {country_code}"))?;

    for city in &country.cities {
        for server in &city.servers {
            // Quarantined servers must not be used.
            if server.quarantined {
                continue;
            }

            // Compatibility path for records without an explicit
            // protocol list, like the current Remote Settings data.
            if server.protocols.is_empty() {
                return Ok(SelectedServer {
                    country_code: country.code.clone(),
                    country_name: country.name.clone(),
                    city_code: city.code.clone(),
                    hostname: server.hostname.clone(),
                    port: server.port,
                    scheme: "https".to_string(),
                    protocol: "connect".to_string(),
                });
            }

            // When protocols are provided, select CONNECT only.
            let Some(protocol) = server
                .protocols
                .iter()
                .find(|protocol| protocol.name.eq_ignore_ascii_case("connect"))
            else {
                continue;
            };

            let scheme = protocol
                .scheme
                .as_deref()
                .filter(|scheme| !scheme.is_empty())
                .unwrap_or("https");

            // This implementation currently targets HTTPS-based HTTP/2.
            if !scheme.eq_ignore_ascii_case("https") {
                continue;
            }

            let hostname = protocol
                .host
                .as_deref()
                .filter(|host| !host.trim().is_empty())
                .unwrap_or(&server.hostname);

            let port = protocol
                .port
                .filter(|port| *port > 0)
                .unwrap_or(server.port);

            return Ok(SelectedServer {
                country_code: country.code.clone(),
                country_name: country.name.clone(),
                city_code: city.code.clone(),
                hostname: hostname.to_string(),
                port,
                scheme: scheme.to_string(),
                protocol: "connect".to_string(),
            });
        }
    }

    Err(format!(
        "No usable CONNECT server found for country {}",
        country.code
    ))
}

//test
#[cfg(test)]
mod tests {
    use super::*;
    use crate::serverlist::models::ServerListResponse;

    fn parse_test_list(json: &str) -> ServerListResponse {
        serde_json::from_str(json).expect("Test JSON should be valid")
    }

    #[test]
    fn selects_legacy_server_without_protocols() {
        let json = r#"
        {
            "data": [{
                "code": "DE",
                "name": "Germany",
                "locked": false,
                "cities": [{
                    "code": "MUC",
                    "name": "Munich",
                    "servers": [{
                        "hostname": "legacy.example.com",
                        "port": 2499
                    }]
                }]
            }]
        }
        "#;

        let list = parse_test_list(json);
        let selected = select_server(&list, "DE").unwrap();

        assert_eq!(selected.hostname, "legacy.example.com");
        assert_eq!(selected.port, 2499);
        assert_eq!(selected.protocol, "connect");
        assert_eq!(selected.scheme, "https");
    }

    #[test]
    fn selects_connect_protocol_endpoint() {
        let json = r#"
        {
            "data": [{
                "code": "DE",
                "name": "Germany",
                "locked": false,
                "cities": [{
                    "code": "MUC",
                    "name": "Munich",
                    "servers": [{
                        "hostname": "legacy.example.com",
                        "port": 2499,
                        "quarantined": false,
                        "protocols": [
                            {
                                "name": "masque",
                                "host": "masque.example.com",
                                "port": 443,
                                "scheme": "https"
                            },
                            {
                                "name": "connect",
                                "host": "connect.example.com",
                                "port": 8443,
                                "scheme": "https"
                            }
                        ]
                    }]
                }]
            }]
        }
        "#;

        let list = parse_test_list(json);
        let selected = select_server(&list, "DE").unwrap();

        assert_eq!(selected.hostname, "connect.example.com");
        assert_eq!(selected.port, 8443);
        assert_eq!(selected.protocol, "connect");
    }

    #[test]
    fn skips_quarantined_servers() {
        let json = r#"
        {
            "data": [{
                "code": "DE",
                "name": "Germany",
                "locked": false,
                "cities": [{
                    "code": "MUC",
                    "name": "Munich",
                    "servers": [
                        {
                            "hostname": "blocked.example.com",
                            "port": 2499,
                            "quarantined": true
                        },
                        {
                            "hostname": "healthy.example.com",
                            "port": 2499,
                            "quarantined": false
                        }
                    ]
                }]
            }]
        }
        "#;

        let list = parse_test_list(json);
        let selected = select_server(&list, "DE").unwrap();

        assert_eq!(selected.hostname, "healthy.example.com");
    }

    #[test]
    fn rejects_locked_country() {
        let json = r#"
        {
            "data": [{
                "code": "DE",
                "name": "Germany",
                "locked": true,
                "cities": []
            }]
        }
        "#;

        let list = parse_test_list(json);

        assert!(select_server(&list, "DE").is_err());
    }

    #[test]
    fn selects_locked_country_with_upgraded_entitlement() {
        let json = r#"
    {
        "data": [{
            "code": "NO",
            "name": "Norway",
            "locked": true,
            "cities": [{
                "code": "OSL",
                "name": "Oslo",
                "servers": [{
                    "hostname": "osl65.m1.fastly-masque.net",
                    "port": 2499
                }]
            }]
        }]
    }
    "#;

        let list = parse_test_list(json);
        let selected = select_server(&list, "NO").unwrap();

        assert_eq!(selected.country_code, "NO");
        assert_eq!(selected.hostname, "osl65.m1.fastly-masque.net");
    }

    #[test]
    fn rejects_country_without_connect_server() {
        let json = r#"
        {
            "data": [{
                "code": "DE",
                "name": "Germany",
                "locked": false,
                "cities": [{
                    "code": "MUC",
                    "name": "Munich",
                    "servers": [{
                        "hostname": "masque.example.com",
                        "port": 2499,
                        "protocols": [{
                            "name": "masque",
                            "host": "masque.example.com",
                            "port": 2499,
                            "scheme": "https"
                        }]
                    }]
                }]
            }]
        }
        "#;

        let list = parse_test_list(json);

        assert!(select_server(&list, "DE").is_err());
    }
}
