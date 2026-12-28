import gzip
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "wazuh"))

import b_resumen as B  # noqa: E402

AHORA = datetime(2026, 12, 10, 11, 0)


def alerta(rid, nivel, grupos=(), agente_ip="198.18.66.48", ts="2026-12-10T09:00:00.000-0300",
           desc="x", **extra):
    a = {"timestamp": ts, "rule": {"level": nivel, "description": desc, "id": rid, "groups": list(grupos)},
         "agent": {"id": "101", "name": "web-wp1", "ip": agente_ip}, "id": "17.1"}
    a.update(extra)
    return json.dumps(a, separators=(",", ":"))   # compacto, como Wazuh


class TestBResumen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def correr(self, lineas, gz_lineas=None):
        (self.dir / "alerts.json").write_text("\n".join(lineas) + "\n")
        if gz_lineas:
            ayer = AHORA - timedelta(days=1)
            d = self.dir / str(ayer.year) / "Dec"
            d.mkdir(parents=True, exist_ok=True)
            with gzip.open(d / ("ossec-alerts-%02d.json.gz" % ayer.day), "wt") as f:
                f.write("\n".join(gz_lineas) + "\n")
        errores = {"lineas_malas": 0, "archivos": []}
        c = B.nuevos_contadores()
        desde = AHORA - timedelta(hours=48)
        return B.construir(B.leer(B.archivos(AHORA, str(self.dir)), desde, errores, c), c,
                           AHORA, desde, [], None, errores)

    def test_webshell_y_ruido(self):
        r = self.correr([
            alerta("100613", 12, ["webshell"], syscheck={"path": "/var/www/html/up/a.php", "event": "added"}),
            alerta("31301", 3), alerta("31120", 5), alerta("2904", 7),                   # ruido por regla
            alerta("100222", 10, syscheck={"path": "/etc/systemd/system/snap.lxd.activate.service"}),
            alerta("550", 7, syscheck={"path": "/etc/letsencrypt/renewal/x.conf"}),
            alerta("554", 5, syscheck={"path": "/etc/ssl/x.pem"}),                         # 554 fuera de web
            alerta("554", 5, syscheck={"path": "/dev/shm/x"}),                             # 554 en /dev/shm: sí
        ])
        e = r["agentes"]["198.18.66.48"]
        self.assertEqual(e["categorias"], {"webshell": 1, "archivos": 1})
        self.assertIn("2904", r["excluidas"])
        self.assertIn("100222 (filtro)", r["excluidas"])

    def test_privacidad(self):
        r = self.correr([
            alerta("100221", 10, full_log="sudo:  juan.perez : TTY=pts/0 ; USER=root ; password=hunter2",
                   desc="Logon User:\\11111111-1 juan@example.edu",
                   syscheck={"path": "/etc/sudoers.d/juan"}),
            alerta("100502", 12, ["leakwatch"], full_log="admin:Secreta123", data={"leak": "admin:Secreta123"}),
            alerta("5715", 3, data={"srcip": "1.2.3.4", "dstuser": "maria"},
                   full_log="Accepted publickey for maria from 1.2.3.4"),
        ])
        texto = json.dumps(r, ensure_ascii=False)
        for secreto in ("juan", "hunter2", "11111111", "example.edu", "Secreta123", "maria"):
            self.assertNotIn(secreto, texto, secreto)

    def test_login_ssh_solo_externo_y_siem_ignorado(self):
        self.addCleanup(setattr, B, "IPS_IGNORAR_40112", B.IPS_IGNORAR_40112)
        B.IPS_IGNORAR_40112 = {"198.18.1.121"}          # en producción viene de /etc/resumidor_wazuh.json
        r = self.correr([
            alerta("5715", 3, data={"srcip": "198.18.12.103"}),
            alerta("40112", 10, data={"srcip": "198.18.1.121"}),
            alerta("5715", 3, agente_ip="198.18.10.5", data={"srcip": "200.1.1.1"}),
        ])
        self.assertNotIn("198.18.66.48", r["agentes"])
        self.assertEqual(r["agentes"]["198.18.10.5"]["categorias"], {"login": 1})

    def test_suricata_va_a_la_ip_interna(self):
        r = self.correr([alerta("100312", 10, ["suricata"], agente_ip="198.18.12.13",
                                data={"src_ip": "198.235.24.58", "dest_ip": "198.18.10.41", "dest_port": "80"})])
        self.assertIn("198.18.10.41", r["agentes"])
        self.assertNotIn("198.18.12.13", r["agentes"])

    def test_puertos_nuevos(self):
        log = ("ossec: output: 'netstat listening ports':\ntcp 0.0.0.0:22 0.0.0.0:* 1/sshd\n"
               "tcp 0.0.0.0:4444 0.0.0.0:* 99/nc\nPrevious output:\nossec: output: 'netstat listening ports':\n"
               "tcp 0.0.0.0:22 0.0.0.0:* 1/sshd\n")
        self.assertEqual(B.puertos_nuevos(log), ["tcp 0.0.0.0:4444 0.0.0.0:* 99/nc"])

    def test_ventana_48h_y_gz(self):
        r = self.correr([alerta("100613", 12, ["webshell"])],
                        gz_lineas=[alerta("100620", 7, ["webshell"], ts="2026-12-09T20:00:00.000-0300"),
                                   alerta("100253", 10, ts="2026-12-08T09:00:00.000-0300")])  # fuera
        cats = r["agentes"]["198.18.66.48"]["alertas"]
        self.assertEqual(sorted(a["regla"] for a in cats), ["100613", "100620"])

    def test_inventario_global_db(self):
        db = self.dir / "global.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE agent (id INTEGER, name TEXT, ip TEXT, register_ip TEXT, connection_status TEXT)")
        con.executemany("INSERT INTO agent VALUES (?,?,?,?,?)",
                        [(0, "manager", "127.0.0.1", "127.0.0.1", "active"),
                         (5, "web", "198.18.66.48", "any", "active"),
                         (6, "nat", "any", "198.18.10.5", "disconnected")])
        con.commit()
        con.close()
        inv, err = B.inventario(str(db))
        self.assertIsNone(err)
        self.assertEqual([(a["id"], a["ip"]) for a in inv], [("005", "198.18.66.48"), ("006", "198.18.10.5")])
        self.assertIsNotNone(B.inventario(str(self.dir / "no_existe.db"))[1])


if __name__ == "__main__":
    unittest.main()
