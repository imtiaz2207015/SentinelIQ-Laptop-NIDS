# Raspberry Pi Sensor & Firewall Setup (Unverified on Hardware)

> **Status: Unverified on hardware.** No Raspberry Pi was available during testing on this machine. `MachineLearningCVE/pi_enforcer.py` (`iptables`, `DRY_RUN=1` default) was verified only with mocked unit tests (`17 passed` sensor suite), not on real `iptables` or Raspberry Pi hardware.

## Suricata Alert Forwarder (`suricata_forwarder.py`)

`MachineLearningCVE/suricata_forwarder.py` tails `/var/log/suricata/eve.json` on a Raspberry Pi and forwards Suricata alerts using your `SENSOR_KEY` (`X-Sensor-Key` header):
- When `SERVER_URL` is set (recommended, matching `docker-compose.sensor.yml`), it posts batch payloads to `POST <SERVER_URL>/api/ingest/alerts`.
- *(Note: set only `SERVER_URL`; if `PLATFORM_URL` is also set it takes priority and uses the older `/api/alerts/ingest` endpoint.)*

### 1. Copy files to the Pi
```bash
scp MachineLearningCVE/suricata_forwarder.py MachineLearningCVE/suricata-forwarder.service <PI_USER>@<PI_IP>:/tmp/
```

### 2. Create `/etc/nids-sensor.env` on the Pi (root-only permissions)
Use placeholders only — never commit real keys or passwords:
```bash
sudo tee /etc/nids-sensor.env > /dev/null <<'EOF'
SERVER_URL=http://<SERVER_HOST>:8088
SENSOR_KEY=<YOUR_SENSOR_KEY_FROM_SETTINGS>
EVE_PATH=/var/log/suricata/eve.json
EOF
sudo chmod 600 /etc/nids-sensor.env
```

Optional flags:
- `FORWARD_DECODER_EVENTS=1` — forward `SURICATA ` decoder/protocol events (ignored by default)
- `FORWARD_TEST_RULE=1` — forward SID `1000001` test alerts (ignored by default)

### 3. Install and enable the `systemd` service
```bash
sudo mkdir -p /opt/nids-sensor
sudo cp /tmp/suricata_forwarder.py /opt/nids-sensor/suricata_forwarder.py
sudo chmod 755 /opt/nids-sensor/suricata_forwarder.py
sudo cp /tmp/suricata-forwarder.service /etc/systemd/system/suricata-forwarder.service
sudo systemctl daemon-reload
sudo systemctl enable --now suricata-forwarder.service
```

### 4. Check status and logs
```bash
sudo systemctl status suricata-forwarder.service
sudo journalctl -u suricata-forwarder.service -f
```
