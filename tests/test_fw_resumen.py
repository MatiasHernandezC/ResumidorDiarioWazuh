import gzip
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "wazuh"))

import fw_resumen as F  # noqa: E402

AHORA = datetime(2026, 12, 10, 11, 0)


def alerta(rid, nivel, grupos, data, ts="2026-12-10T09:00:00.000-0300", agente="003", desc="x"):
    return {"timestamp": ts, "rule": {"id": rid, "level": nivel, "groups": grupos, "description": desc},
            "agent": {"id": agente}, "data": data}


MINERIA = alerta("100324", 12, ["local", "fw_accionable", "fw_mineria"],
                 {"srcip": "198.18.181.29", "dstip": "205.172.58.170", "dstport": "10128",
                  "srcintf": "backbone", "app": "Monero.Cryptocurrency.Miner"})
EXPOSICION = alerta("100377", 12, ["fortigate_lateral", "fw_accionable", "fw_exposicion"],
                    {"srcip": "35.210.80.36", "dstip": "198.18.64.220", "dstport": "5985",
                     "srcintf": "port35", "dstintf": "DMZ", "policyid": "389"})
SALIDA = alerta("100705", 10, ["fortigate_v6", "fw_accionable", "fw_salida"],
                {"srcip": "198.18.66.137", "dstip": "89.194.92.110", "dstport": "27017",
                 "srcintf": "Servidores", "dstcountry": "United States"})
EXPLOTACION = alerta("100313", 10, ["local", "fortigate_triage", "fw_accionable"],
                     {"srcip": "198.18.66.48", "dstip": "198.18.9.42", "srcintf": "Servidores",
                      "attack": "PHP.Filters.Chain.Remote.Code.Execution"})
VPN = alerta("100340", 7, ["fw_telemetria", "fw_vpn"],
             {"action": "ssl-login-fail", "srccountry": "Chile"},
             desc="FortiGate | VPN | Acceso denegado a usuario válido juan.perez desde 1.2.3.4")
VPN_ACC = alerta("100343", 12, ["fw_accionable", "fw_vpn"],
                 {"action": "tunnel-up", "srccountry": "Peru"},
                 desc="FortiGate | VPN | Éxito tras fallos para usuario juan.perez")


def resumen(alertas, historial):
    errores = {"lineas_malas": 0, "archivos": []}
    alertas = [dict(a, _ts=F.parse_ts(a["timestamp"])) for a in alertas]
    return F.construir(iter(alertas), AHORA, AHORA - timedelta(hours=24), historial, errores)


class TestFwResumen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hist = str(Path(self.tmp.name) / "h" / "historial.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_tema_por_grupo_y_por_regla(self):
        self.assertEqual(F.tema_de(MINERIA["rule"]), "mineria")
        self.assertEqual(F.tema_de(EXPLOTACION["rule"]), "explotacion")
        self.assertEqual(F.tema_de({"id": "999", "groups": []}), "otro")

    def test_sujeto_es_destino_en_exposicion(self):
        r = resumen([EXPOSICION, SALIDA], self.hist)
        sujetos = {c["regla"]: c["sujeto"] for c in r["casos"]}
        self.assertEqual(sujetos["100377"], "198.18.64.220")
        self.assertEqual(sujetos["100705"], "198.18.66.137")

    def test_conteos_y_agente_manager_excluido(self):
        otra = alerta("550", 7, ["syscheck"], {}, agente="000")
        r = resumen([MINERIA, MINERIA, VPN, otra], self.hist)
        self.assertEqual((r["total"], r["accionables"], r["telemetria"]), (3, 2, 1))
        self.assertEqual(r["casos"][0]["n"], 2)

    def test_indice_por_ip(self):
        r = resumen([SALIDA, EXPLOTACION, MINERIA], self.hist)
        ip = r["por_ip"]["198.18.66.137"]
        self.assertTrue(ip["servidor"])
        self.assertEqual(ip["temas"]["salida"]["ejemplos"], ["89.194.92.110:27017 (United States)"])
        # backbone no es zona de servidores, pero entra por tener accionables
        self.assertFalse(r["por_ip"]["198.18.181.29"]["servidor"])

    def test_oculta_usuarios_vpn(self):
        r = resumen([VPN_ACC], self.hist)
        texto = json.dumps(r, ensure_ascii=False)
        self.assertNotIn("juan.perez", texto)
        self.assertEqual(r["casos"][0]["sujeto"], "VPN desde Peru")

    def test_dias_seguidos(self):
        Path(self.hist).parent.mkdir(parents=True)
        previo = {(AHORA - timedelta(days=d)).strftime("%Y-%m-%d"): {"mineria": ["198.18.181.29"]}
                  for d in (1, 2)}
        Path(self.hist).write_text(json.dumps(previo))
        r = resumen([MINERIA], self.hist)
        self.assertEqual(r["persistentes"][0]["dias_seguidos"], 3)
        guardado = json.loads(Path(self.hist).read_text())
        self.assertIn(AHORA.strftime("%Y-%m-%d"), guardado)

    def test_lectura_ventana_gz_y_lineas_malas(self):
        base = Path(self.tmp.name) / "alerts"
        ayer = base / "2026" / "Dec"
        ayer.mkdir(parents=True)
        vieja = dict(MINERIA, timestamp="2026-12-09T08:00:00.000-0300")   # fuera de 24 h
        dentro = dict(SALIDA, timestamp="2026-12-09T20:00:00.000-0300")
        with gzip.open(ayer / "ossec-alerts-09.json.gz", "wt") as f:
            f.write(json.dumps(vieja) + "\n" + json.dumps(dentro) + "\n")
        (base / "alerts.json").write_text(json.dumps(EXPOSICION) + "\nbasura\n")
        errores = {"lineas_malas": 0, "archivos": []}
        rutas = F.archivos(AHORA, str(base))
        leidas = list(F.leer(rutas, AHORA - timedelta(hours=24), errores))
        self.assertEqual([a["rule"]["id"] for a in leidas], ["100705", "100377"])
        self.assertEqual(errores["lineas_malas"], 1)

    def test_salud(self):
        r = resumen([dict(SALIDA, timestamp="2026-12-10T10:50:00.000-0300")], self.hist)
        self.assertTrue(r["salud"]["ok"])
        r = resumen([dict(SALIDA, timestamp="2026-12-10T09:00:00.000-0300")], self.hist)
        self.assertFalse(r["salud"]["ok"])
        futuro = resumen([dict(SALIDA, timestamp="2026-12-10T11:00:30.000-0300")], self.hist)
        self.assertEqual(futuro["salud"]["minutos_sin_eventos"], 0)
        caida = alerta("100161", 12, ["logcollector_health"], {}, ts="2026-12-10T08:15:00.000-0300",
                       desc="Logcollector descartando eventos")
        r = resumen([caida, dict(SALIDA, timestamp="2026-12-10T10:59:00.000-0300")], self.hist)
        self.assertFalse(r["salud"]["ok"])
        self.assertEqual(r["salud"]["ejemplos_salud"], ["2026-12-10 08:15 Logcollector descartando eventos"])


if __name__ == "__main__":
    unittest.main()
