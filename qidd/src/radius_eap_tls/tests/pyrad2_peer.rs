use std::{env, fs, net::Ipv4Addr, path::Path, time::Duration};

use anyhow::{Context, ensure};
use tokio::{net::TcpListener, process::Command, time::timeout};

use super::*;

const PEER_TIMEOUT: Duration = Duration::from_secs(20);

#[tokio::test]
#[ignore = "ci/radius-v11-pyrad2/test.sh installs the source-pinned pyrad2 RADIUS/1.1 client"]
async fn independent_pyrad2_radius_v11_peer() -> anyhow::Result<()> {
    let python = env::var_os("QID_PYTHON").context("run ci/radius-v11-pyrad2/test.sh")?;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let db_dir = test_db_dir()?;
    let mut config = crate::tests::minimal_config();
    config.profile = crate::DeploymentProfile::NetworkAaa;
    let realm = &mut config.realms[0];

    let outer = issue_pki("127.0.0.1")?;
    let [_, _, peer] = &outer;
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = probe.local_addr()?;
    configure_radsec_only(dir, realm, addr, &outer, None)?;
    realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
    let repo = provision_repo(db_dir.path(), realm).await?;
    drop(probe);

    let Identity(client, client_key) = peer;
    let client_cert_path = dir.join("pyrad2-client.pem");
    let client_key_path = dir.join("pyrad2-client-key.pem");
    fs::write(&client_cert_path, client.pem())?;
    fs::write(&client_key_path, client_key.serialize_pem())?;
    let server_ca_path = dir.join("radsec-ca.pem");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/radius-v11-pyrad2/client.py");

    let listeners = crate::start_network_aaa_listeners(&config, repo).await?;
    let run = timeout(
        PEER_TIMEOUT,
        Command::new(python)
            .kill_on_drop(true)
            .arg(&script)
            .arg("--server")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(addr.port().to_string())
            .arg("--client-cert")
            .arg(&client_cert_path)
            .arg("--client-key")
            .arg(&client_key_path)
            .arg("--server-ca")
            .arg(&server_ca_path)
            .arg("--work-dir")
            .arg(dir)
            .output(),
    )
    .await;
    for listener in listeners {
        listener.send(()).ok();
    }
    let output = run
        .context("pyrad2 RADIUS/1.1 peer exceeded its deadline")?
        .context("start the pyrad2 peer")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "pyrad2 peer failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    print!("{stdout}");
    Ok(())
}
