# Antler portable Linux USB setup

A USB drive can run Antler automatically only after an administrator deliberately
boots a computer from a prepared Linux USB system. A normal inserted flash drive
cannot reliably and securely autorun a program on Windows or macOS. Antler must
not be installed as an OS autorun/AutoPlay entry.

## 1. Prepare the USB operating system

Use a trusted Linux distribution's official USB imager and enable persistent
storage if you need configuration to survive reboot. Boot the target computer
from the USB using its firmware boot menu, not by ordinary drive insertion.

## 2. Install Antler

Copy this repository to `/opt/antler` on the persistent Linux system, then:

```bash
sudo apt-get update
sudo apt-get install python3 python3-venv
sudo python3 -m venv /opt/antler/.venv
sudo /opt/antler/.venv/bin/python3 -m pip install pytest psutil
sudo useradd --system --home /opt/antler --shell /usr/sbin/nologin antler
sudo chown -R root:antler /opt/antler
sudo chmod -R 750 /opt/antler
```

## 3. Create or install certificates

On your trusted signing machine, issue a server certificate for the Antler USB
host's stable DNS name or IP address with a Subject Alternative Name. Store:

```text
/etc/antler/server.crt  public certificate
/etc/antler/server.key  private key, mode 0600
```

For mutual TLS, also store `/etc/antler/client-ca.crt`.

Example key permissions:

```bash
sudo mkdir -m 700 /etc/antler
sudo cp server.crt /etc/antler/server.crt
sudo cp server.key /etc/antler/server.key
sudo chmod 600 /etc/antler/server.key
sudo chown root:antler /etc/antler/server.key
```

Never copy database credentials or private keys into public USB directories.
Keep them in `/etc/antler`, which belongs to the booted system.

## 4. Create the protected environment file

```bash
sudo tee /etc/antler/antler.env >/dev/null <<'EOF'
ANTLER_TOKEN=replace-with-a-long-random-secret
ANTLER_DATABASE_API_URL=https://api.example.com/v1/
ANTLER_DATABASE_API_KEY=replace-if-used
ANTLER_ROUTER_API_URL=https://router.example.net/api/v1/
ANTLER_ROUTER_API_KEY=replace-if-used
ANTLER_ROUTER_CLIENTS_ENDPOINT=clients
EOF
sudo chmod 600 /etc/antler/antler.env
sudo chown root:antler /etc/antler/antler.env
```

Do not use these placeholder credentials. Remove database/router variables that
are not configured.

## 5. Enable the USB service

Copy the provided unit and enable it:

```bash
sudo cp /opt/antler/portable/antler-usb.service /etc/systemd/system/antler-usb.service
sudo chmod 644 /etc/systemd/system/antler-usb.service
sudo systemctl daemon-reload
sudo systemctl enable antler-usb.service
sudo systemctl start antler-usb.service
sudo systemctl status antler-usb.service
```

The service starts only after the portable Linux system boots. It listens on
TCP 6777, but TLS is mandatory.

## 6. Optional mutual-TLS launcher configuration

Edit the unit `ExecStart` line to append:

```text
--client-ca-file /etc/antler/client-ca.crt
```

That requires every remote client to present a certificate issued by the named
CA. It should not replace firewall or VPN controls.

## 7. Connect from another computer

Use a trusted VPN or firewall-restricted network, and configure the remote
Antler client with the server CA:

```bash
export ANTLER_TOKEN='the-same-long-random-secret'
python3 antler_server.py client --host antler-core.example.net --port 6777 --ca-file ca.crt
```

For mutual TLS:

```bash
python3 antler_server.py client --host antler-core.example.net --port 6777 --ca-file ca.crt --client-cert device.crt --client-key device.key
```

## 8. Security and ownership

- Only boot the USB in computers you own or administer.
- Ask for permission before attaching or running Antler on another network.
- Encrypt the USB and protect `/etc/antler` with restrictive permissions.
- Firewall port 6777 to the trusted LAN/VPN; never port-forward it publicly.
- Use the booted Linux system's firewall to restrict the Antler service.
- Rotate server certificates and tokens after the USB is lost or shared.
- Antler is metadata-only: it does not capture packet payloads or bypass Wi-Fi encryption.
