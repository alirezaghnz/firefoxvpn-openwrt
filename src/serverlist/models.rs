use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ServerListResponse {
    pub data: Vec<Country>,
}

#[derive(Debug, Deserialize)]
pub struct Country {
    pub code: String,
    pub name: String,
    pub cities: Vec<City>,
    pub locked: bool,
}

#[derive(Debug, Deserialize)]
pub struct City {
    pub code: String,
    pub name: String,
    pub servers: Vec<Server>,
}

#[derive(Debug, Deserialize)]
pub struct Server {
    pub hostname: String,
    pub port: u16,

    #[serde(default)]
    pub quarantined: bool,

    #[serde(default)]
    pub protocols: Vec<ServerProtocol>,
}

#[derive(Debug, Deserialize)]
pub struct ServerProtocol {
    pub name: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub scheme: Option<String>,
}

/// A resolved upstream endpoint selected from the server list.
#[derive(Debug, Clone)]
pub struct SelectedServer {
    pub country_code: String,
    pub country_name: String,
    pub city_code: String,
    pub hostname: String,
    pub port: u16,
    pub scheme: String,
    pub protocol: String,
}
