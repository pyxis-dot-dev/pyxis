use serde::{Serialize, Serializer};
use zbus::{Connection, OwnedObjectPath, Proxy, Signature, Type, fdo::ManagedObjects, interface};
use zeroize::Zeroizing;

use crate::{
    error::{Error, ErrorCode, Result},
    ipc::WifiNetwork,
    session::SharedSecret,
};

const IWD_SERVICE: &str = "net.connman.iwd";
const IWD_ROOT: &str = "/net/connman/iwd";
const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";
const DEVICE_INTERFACE: &str = "net.connman.iwd.Device";
const STATION_INTERFACE: &str = "net.connman.iwd.Station";
const NETWORK_INTERFACE: &str = "net.connman.iwd.Network";
const AGENT_MANAGER_INTERFACE: &str = "net.connman.iwd.AgentManager";
const AGENT_PATH: &str = "/org/pyxis/Sysd/Agent";

fn validate_interface(interface: &str) -> Result<()> {
    let valid = !interface.is_empty()
        && interface.len() <= 15
        && interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(Error::invalid("invalid network interface"))
    }
}

fn validate_ssid(ssid: &str) -> Result<()> {
    if !ssid.is_empty() && ssid.len() <= 32 && !ssid.as_bytes().contains(&0) {
        Ok(())
    } else {
        Err(Error::invalid("invalid Wi-Fi SSID"))
    }
}

fn validate_passphrase(passphrase: &str) -> Result<()> {
    let bytes = passphrase.as_bytes();
    let passphrase_valid =
        (8..=63).contains(&bytes.len()) && bytes.iter().all(|byte| (32..=126).contains(byte));
    let hex_key_valid = bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit);
    if passphrase_valid || hex_key_valid {
        Ok(())
    } else {
        Err(Error::invalid("invalid WPA passphrase"))
    }
}

async fn system_connection() -> Result<Connection> {
    Connection::system()
        .await
        .map_err(|_| Error::dbus("cannot connect to the system bus"))
}

async fn managed_objects(connection: &Connection) -> Result<ManagedObjects> {
    let proxy = Proxy::new(connection, IWD_SERVICE, "/", OBJECT_MANAGER)
        .await
        .map_err(|_| Error::dbus("cannot create iwd object-manager proxy"))?;
    proxy
        .call("GetManagedObjects", &())
        .await
        .map_err(|_| Error::dbus("cannot enumerate iwd objects"))
}

fn property_string(
    objects: &ManagedObjects,
    path: &OwnedObjectPath,
    interface: &str,
    property: &str,
) -> Option<String> {
    let interfaces = objects.get(path)?;
    let properties = interfaces
        .iter()
        .find(|(name, _)| name.as_str() == interface)?
        .1;
    let value = properties.get(property)?;
    let value: &str = value.try_into().ok()?;
    Some(value.to_owned())
}

fn property_bool(
    objects: &ManagedObjects,
    path: &OwnedObjectPath,
    interface: &str,
    property: &str,
) -> bool {
    let Some(interfaces) = objects.get(path) else {
        return false;
    };
    let Some((_, properties)) = interfaces
        .iter()
        .find(|(name, _)| name.as_str() == interface)
    else {
        return false;
    };
    let Some(value) = properties.get(property) else {
        return false;
    };
    bool::try_from(value).unwrap_or(false)
}

fn station_paths(objects: &ManagedObjects) -> Vec<OwnedObjectPath> {
    objects
        .iter()
        .filter(|(_, interfaces)| {
            interfaces
                .keys()
                .any(|name| name.as_str() == STATION_INTERFACE)
        })
        .map(|(path, _)| path.clone())
        .collect()
}

fn find_station(objects: &ManagedObjects, interface: &str) -> Option<OwnedObjectPath> {
    station_paths(objects).into_iter().find(|path| {
        property_string(objects, path, DEVICE_INTERFACE, "Name").as_deref() == Some(interface)
    })
}

async fn ordered_networks(
    connection: &Connection,
    station: &OwnedObjectPath,
) -> Result<Vec<(OwnedObjectPath, i16)>> {
    let proxy = Proxy::new(connection, IWD_SERVICE, station, STATION_INTERFACE)
        .await
        .map_err(|_| Error::dbus("cannot create iwd station proxy"))?;
    proxy
        .call("GetOrderedNetworks", &())
        .await
        .map_err(|_| Error::dbus("cannot list iwd networks"))
}

fn network_from_path(
    objects: &ManagedObjects,
    path: &OwnedObjectPath,
    interface: String,
    signal_strength: Option<i16>,
) -> Option<WifiNetwork> {
    Some(WifiNetwork {
        interface,
        ssid: property_string(objects, path, NETWORK_INTERFACE, "Name")?,
        security: property_string(objects, path, NETWORK_INTERFACE, "Type")?,
        connected: property_bool(objects, path, NETWORK_INTERFACE, "Connected"),
        signal_strength,
    })
}

pub(crate) async fn scan() -> Result<Vec<WifiNetwork>> {
    let connection = system_connection().await?;
    let objects = managed_objects(&connection).await?;

    for station in station_paths(&objects) {
        let Ok(proxy) = Proxy::new(&connection, IWD_SERVICE, &station, STATION_INTERFACE).await
        else {
            continue;
        };
        let result: zbus::Result<()> = proxy.call("Scan", &()).await;
        if result.is_err() {
            // A concurrent iwd scan is harmless; return the currently known set.
            continue;
        }
    }

    let objects = managed_objects(&connection).await?;
    let mut networks = Vec::new();
    for station in station_paths(&objects) {
        let Some(interface) = property_string(&objects, &station, DEVICE_INTERFACE, "Name") else {
            continue;
        };
        let Ok(ordered) = ordered_networks(&connection, &station).await else {
            continue;
        };
        for (path, signal) in ordered {
            if let Some(network) =
                network_from_path(&objects, &path, interface.clone(), Some(signal))
            {
                networks.push(network);
            }
        }
    }
    networks
        .sort_by(|left, right| (&left.interface, &left.ssid).cmp(&(&right.interface, &right.ssid)));
    Ok(networks)
}

pub(crate) async fn disconnect(interface: &str) -> Result<()> {
    validate_interface(interface)?;
    let connection = system_connection().await?;
    let objects = managed_objects(&connection).await?;
    let station = find_station(&objects, interface)
        .ok_or(Error::new(ErrorCode::NotFound, "Wi-Fi interface not found"))?;
    let proxy = Proxy::new(&connection, IWD_SERVICE, &station, STATION_INTERFACE)
        .await
        .map_err(|_| Error::dbus("cannot create iwd station proxy"))?;
    let result: zbus::Result<()> = proxy.call("Disconnect", &()).await;
    result.map_err(|_| Error::dbus("iwd disconnect failed"))
}

/// A D-Bus string that remains zeroizing until zbus has serialized it.
struct SecretString(Zeroizing<String>);

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl Type for SecretString {
    const SIGNATURE: &'static Signature = &Signature::Str;
}

struct IwdAgent {
    network: OwnedObjectPath,
    secret: SharedSecret,
}

#[interface(name = "net.connman.iwd.Agent")]
impl IwdAgent {
    async fn request_passphrase(
        &self,
        network: OwnedObjectPath,
    ) -> zbus::fdo::Result<SecretString> {
        if network != self.network {
            return Err(zbus::fdo::Error::Failed(
                "passphrase requested for an unexpected network".to_owned(),
            ));
        }
        let secret = self.secret.lock().await.clone();
        match secret {
            Some(secret) => Ok(SecretString(secret)),
            None => Err(zbus::fdo::Error::Failed(
                "no passphrase is available".to_owned(),
            )),
        }
    }

    async fn cancel(&self) {
        self.secret.lock().await.take();
    }

    async fn release(&self) {
        self.secret.lock().await.take();
    }
}

pub(crate) async fn connect(interface: &str, ssid: &str, secret: SharedSecret) -> Result<()> {
    validate_interface(interface)?;
    validate_ssid(ssid)?;

    let connection = system_connection().await?;
    let objects = managed_objects(&connection).await?;
    let station = find_station(&objects, interface)
        .ok_or(Error::new(ErrorCode::NotFound, "Wi-Fi interface not found"))?;
    let ordered = ordered_networks(&connection, &station).await?;

    let mut selected = None;
    for (path, _) in ordered {
        if property_string(&objects, &path, NETWORK_INTERFACE, "Name").as_deref() == Some(ssid) {
            let Some(security) = property_string(&objects, &path, NETWORK_INTERFACE, "Type") else {
                continue;
            };
            selected = Some((path, security));
            break;
        }
    }
    let (network, security) = selected.ok_or(Error::new(
        ErrorCode::NotFound,
        "Wi-Fi network not found; scan first",
    ))?;

    {
        let passphrase = secret.lock().await;
        match (security.as_str(), passphrase.as_ref()) {
            ("open", None) => {}
            ("open", Some(_)) => return Err(Error::invalid("open network needs no passphrase")),
            ("psk", Some(passphrase)) => validate_passphrase(passphrase)?,
            ("psk", None) => return Err(Error::invalid("WPA passphrase required")),
            _ => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "only open and WPA-PSK networks are supported",
                ));
            }
        }
    }

    let network_proxy = Proxy::new(&connection, IWD_SERVICE, &network, NETWORK_INTERFACE)
        .await
        .map_err(|_| Error::dbus("cannot create iwd network proxy"))?;
    let agent_path = OwnedObjectPath::try_from(AGENT_PATH)
        .map_err(|_| Error::dbus("invalid internal iwd agent path"))?;
    connection
        .object_server()
        .at(
            AGENT_PATH,
            IwdAgent {
                network: network.clone(),
                secret: secret.clone(),
            },
        )
        .await
        .map_err(|_| Error::dbus("cannot export iwd agent"))?;

    let manager = Proxy::new(&connection, IWD_SERVICE, IWD_ROOT, AGENT_MANAGER_INTERFACE)
        .await
        .map_err(|_| Error::dbus("cannot create iwd agent-manager proxy"))?;
    let register_result: zbus::Result<()> = manager.call("RegisterAgent", &agent_path).await;
    register_result.map_err(|_| Error::dbus("cannot register iwd agent"))?;

    let connect_result: zbus::Result<()> = network_proxy.call("Connect", &()).await;

    secret.lock().await.take();
    let unregister_result: zbus::Result<()> = manager.call("UnregisterAgent", &agent_path).await;

    connect_result.map_err(|_| Error::dbus("iwd network connection failed"))?;
    unregister_result.map_err(|_| Error::dbus("cannot unregister iwd agent"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_interface, validate_passphrase, validate_ssid};

    #[test]
    fn wifi_inputs_are_bounded() {
        assert!(validate_interface("wlan0").is_ok());
        assert!(validate_interface("../../wlan0").is_err());
        assert!(validate_interface("interface-name-too-long").is_err());
        assert!(validate_ssid("network").is_ok());
        assert!(validate_ssid("").is_err());
        assert!(validate_ssid(&"x".repeat(33)).is_err());
        assert!(validate_passphrase("eight+chars").is_ok());
        assert!(validate_passphrase("short").is_err());
        assert!(validate_passphrase(&"a".repeat(64)).is_ok());
    }
}
