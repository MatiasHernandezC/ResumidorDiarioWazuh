import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import cruce  # noqa: E402


def tema(n=3, acc=1, primera="2026-12-10 08:00", ultima="2026-12-10 09:00", ej=("x",)):
    return {"n": n, "acc": acc, "reglas": {}, "primera": primera, "ultima": ultima, "ejemplos": list(ej)}


def alerta(regla, cat, nivel=12, primera="2026-12-10 10:00", ultima="2026-12-10 10:30"):
    return {"regla": regla, "cat": cat, "nivel": nivel, "descripcion": f"regla {regla}", "n": 1,
            "primera": primera, "ultima": ultima, "ejemplos": ["/var/www/html/uploads/a.php"]}


FW = {
    "por_ip": {
        # explotación recibida + webshell en el B -> P1; además es origen (100313) -> P3
        "198.18.66.48": {"zona": "Servidores", "servidor": True, "accionables": 2,
                          "temas": {"ataque_recibido": tema(acc=0), "explotacion": tema()}},
        # AnyDesk + usuario nuevo en sudo -> P6 y P2
        "198.18.66.191": {"zona": "Servidores", "servidor": True, "accionables": 5,
                           "temas": {"acceso_remoto": tema()}},
        # minería, sin agente -> cobertura
        "198.18.181.29": {"zona": "backbone", "servidor": False, "accionables": 17,
                           "temas": {"mineria": tema()}},
        # servidor sin agente y sin accionables -> cuenta en cobertura
        "198.18.64.81": {"zona": "DMZ", "servidor": True, "accionables": 0,
                          "temas": {"navegacion": tema(acc=0)}},
        # salida anómala, el B tiene webshell pero 5 días antes -> sin patrón por ventana
        "198.18.66.137": {"zona": "Servidores", "servidor": True, "accionables": 4,
                           "temas": {"salida": tema(primera="2026-12-10 11:00", ultima="2026-12-10 13:00")}},
    }
}
B = {
    "agentes": {
        "198.18.66.48": {"nombres": ["web-wp1"], "nivel_max": 12, "n": 3,
                          "categorias": {"webshell": 1, "web_ataque": 2},
                          "alertas": [alerta("100613", "webshell"), alerta("31153", "web_ataque", 10)]},
        "198.18.66.191": {"nombres": ["srv191"], "nivel_max": 10, "n": 1,
                           "categorias": {"usuarios": 1},
                           "alertas": [alerta("100253", "usuarios", 10)]},
        "198.18.66.137": {"nombres": ["db-nosql"], "nivel_max": 12, "n": 1, "categorias": {"webshell": 1},
                           "alertas": [alerta("100620", "webshell", primera="2026-12-05 10:00",
                                              ultima="2026-12-05 10:00")]},
        # solo B: wp_login sin nada en el firewall -> aparece, sin patrón
        "198.18.66.40": {"nombres": ["web-wp-qa"], "nivel_max": 12, "n": 1, "categorias": {"wp_login": 1},
                          "alertas": [alerta("100626", "wp_login")]},
    },
    "inventario": [{"id": "001", "nombre": "web-wp1", "ip": "198.18.66.48"},
                   {"id": "002", "nombre": "srv191", "ip": "198.18.66.191"},
                   {"id": "003", "nombre": "db-nosql", "ip": "198.18.66.137"},
                   {"id": "004", "nombre": "web-wp-qa", "ip": "198.18.66.40"}],
}


class TestCruce(unittest.TestCase):
    def setUp(self):
        self.c = cruce.cruzar(FW, B)
        self.por_ip = {s["ip"]: s for s in self.c["servidores"]}

    def ids(self, ip):
        return [p["id"] for p in self.por_ip[ip]["patrones"]]

    def test_ataque_y_webshell(self):
        # solo ataques bloqueados (telemetría) -> sería P8, pero hay un patrón fuerte (P3) y P8 no se lista
        self.assertNotIn("P8", self.ids("198.18.66.48"))
        self.assertNotIn("P1", self.ids("198.18.66.48"))
        self.assertTrue(self.por_ip["198.18.66.48"]["fuerte"])
        self.assertIn("P3", self.ids("198.18.66.48"))

    def test_p8_es_debil(self):
        fw = {"por_ip": {"198.18.66.9": {"zona": "Servidores", "servidor": True, "accionables": 0,
                                          "temas": {"ataque_recibido": tema(acc=0)}}}}
        b = {"agentes": {"198.18.66.9": {"nombres": ["web"], "nivel_max": 10, "n": 1,
                                          "categorias": {"web_exito": 1},
                                          "alertas": [alerta("100254", "web_exito", 10)]}}, "inventario": []}
        c = cruce.cruzar(fw, b)
        self.assertEqual((c["con_patron"], c["senal_debil"]), (0, 1))
        self.assertFalse(c["servidores"][0]["fuerte"])

    def test_intrusion_y_webshell_es_p1(self):
        fw = {"por_ip": {"198.18.66.48": {"zona": "Servidores", "servidor": True, "accionables": 1,
                                           "temas": {"intrusion": tema()}}}}
        c = cruce.cruzar(fw, B)
        self.assertEqual(c["servidores"][0]["patrones"][0]["id"], "P1")

    def test_acceso_remoto_y_cuentas(self):
        self.assertIn("P6", self.ids("198.18.66.191"))

    def test_ventana_temporal(self):
        self.assertEqual(self.ids("198.18.66.137"), [])
        self.assertTrue(self.por_ip["198.18.66.137"]["ambos"])

    def test_solo_b_grave_aparece_sin_patron(self):
        s = self.por_ip["198.18.66.40"]
        self.assertEqual(s["patrones"], [])
        self.assertFalse(s["ambos"])

    def test_orden_patrones_primero(self):
        primeros = [s["ip"] for s in self.c["servidores"][:2]]
        self.assertEqual(set(primeros), {"198.18.66.48", "198.18.66.191"})
        self.assertEqual(self.c["servidores"][0]["ip"], "198.18.66.191")  # P2 (95) > P3 (90)

    def test_cobertura(self):
        cob = self.c["cobertura"]
        self.assertEqual(cob["servidores_vistos"], 4)
        self.assertEqual(cob["con_agente"], 3)
        sin = [x["ip"] for x in cob["sin_agente"]]
        self.assertEqual(sin, ["198.18.181.29", "198.18.64.81"])       # accionables primero
        self.assertFalse(self.por_ip["198.18.181.29"]["tiene_agente"])

    def test_errores_y_hallazgos(self):
        self.assertIn("error", cruce.cruzar(None, B))
        self.assertIn("error", cruce.cruzar(FW, {"error": "sin sudoers"}))
        self.assertTrue(cruce.tiene_hallazgos(self.c))
        self.assertFalse(cruce.tiene_hallazgos({"error": "x"}))

    def test_agente_detenido_no_basta(self):
        fw = {"por_ip": {"198.18.66.10": {"zona": "Servidores", "servidor": True, "accionables": 0,
                                           "temas": {"ataque_recibido": tema(acc=0)}}}}
        b = {"agentes": {"198.18.66.10": {"nombres": ["x"], "nivel_max": 10, "n": 1,
                                           "categorias": {"sabotaje": 1},
                                           "alertas": [alerta("100251", "sabotaje", 10)]}},
             "inventario": []}
        self.assertEqual(cruce.cruzar(fw, b)["servidores"], [])
        fw["por_ip"]["198.18.66.10"]["temas"]["salida"] = tema()
        fw["por_ip"]["198.18.66.10"]["accionables"] = 1
        # aunque el servidor tenga actividad en el firewall: suele ser apt reiniciando el agente
        self.assertEqual(cruce.cruzar(fw, b)["servidores"][0]["patrones"], [])
        # el ransomware sí cuenta
        b["agentes"]["198.18.66.10"]["alertas"].append(alerta("100400", "ransomware", 12))
        b["agentes"]["198.18.66.10"]["categorias"]["ransomware"] = 1
        s = cruce.cruzar(fw, b)["servidores"][0]
        self.assertEqual(s["patrones"][0]["id"], "P7")
        self.assertTrue(s["fuerte"])

    def _servidor(self, temas, cat="webshell"):
        fw = {"por_ip": {"198.18.66.10": {"zona": "Servidores", "servidor": True,
                                           "accionables": sum(v.get("acc", 0) for v in temas.values()),
                                           "temas": temas}}}
        b = {"agentes": {"198.18.66.10": {"nombres": ["x"], "nivel_max": 12, "n": 1, "categorias": {cat: 1},
                                           "alertas": [alerta("100620", cat, 12)]}}, "inventario": []}
        return cruce.cruzar(fw, b)["servidores"][0]

    def test_telemetria_del_firewall_no_hace_patron_fuerte(self):
        s = self._servidor({"salida": tema(acc=0)})
        self.assertFalse(s["fuerte"])
        self.assertEqual(s["patrones"][0]["id"], "P2")      # queda como señal débil
        self.assertTrue(self._servidor({"salida": tema(acc=2)})["fuerte"])

    def test_navegacion_y_correo_no_son_salida_anomala(self):
        s = self._servidor({"navegacion": tema(acc=1, ej=("archive.ubuntu.com",)), "correo": tema(acc=1)})
        self.assertEqual(s["patrones"], [])

    def test_ataques_recibidos_no_hacen_pivote(self):
        # "explotación desde" el servidor + solo ataques web recibidos: no es P3
        s = self._servidor({"explotacion": tema(acc=2)}, cat="web_ataque")
        self.assertEqual(s["patrones"], [])

    def test_caso_dns_no_se_lista(self):
        self.assertFalse(cruce.caso_util({"tema": "mineria", "ejemplos": ["Monero 173.245.58.140:53"]}))
        self.assertTrue(cruce.caso_util({"tema": "mineria", "ejemplos": ["Monero 205.172.58.170:10128"]}))

    def test_mineria_por_dns_es_un_resolver(self):
        s = self._servidor({"mineria": tema(acc=4, ej=("Monero 173.245.58.140:53", "Monero 108.162.192.140:53"))})
        self.assertEqual(s["patrones"], [])
        s = self._servidor({"mineria": tema(acc=4, ej=("Monero 205.172.58.170:10128",))})
        self.assertTrue(s["fuerte"])

    def test_todos_los_patrones_tienen_marco(self):
        self.assertEqual({p[0] for p in cruce.PATRONES}, set(cruce.MARCO))

    def test_cerca(self):
        self.assertTrue(cruce.cerca("2026-12-10 08:00", "2026-12-10 09:00", "2026-12-11 08:00", "2026-12-11 08:00"))
        self.assertFalse(cruce.cerca("2026-12-08 08:00", "2026-12-08 09:00", "2026-12-10 08:00", "2026-12-10 08:00"))
        self.assertTrue(cruce.cerca(None, None, "2026-12-10 08:00", "2026-12-10 08:00"))


if __name__ == "__main__":
    unittest.main()
