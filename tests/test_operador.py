import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import operador  # noqa: E402

FW = {"generado": "2026-12-15 06:00", "desde": "2026-12-14 06:00",
      "por_ip": {"198.18.64.220": {"zona": "DMZ", "accionables": 9, "temas": {
                     "exposicion": {"acc": 9, "reglas": {"100410": 121}},
                     "salida": {"acc": 0, "reglas": {"100420": 5}}}}},
      "casos": [{"regla": "100700", "nivel": 13, "tema": "intrusion", "sujeto": "198.18.66.9",
                 "descripcion": "IPS", "n": 3, "primera": "a", "ultima": "b", "ejemplos": ["x"]}]}
EV = {"escalando": [], "persistentes": [
    {"ip": "198.18.64.220", "fuente": "fw", "clave": "exposicion", "etiqueta": "Exposición", "seguidos": 5}]}
CRUCE = {"servidores": [{"ip": "198.18.66.48", "fuerte": True, "tiene_agente": True, "nombres": ["wp1"],
                         "patrones": [{"id": "P3", "nombre": "Pivote", "explicacion": "x",
                                       "evidencia_fw": [{"tema": "explotacion"}],
                                       "evidencia_b": [{"regla": "31103"}]}]}],
         "evolucion": EV,
         "salud": {"problemas": [{"ip": "198.18.66.106", "clave": "disco", "nombre": "app-crm", "detalle": ""},
                                 {"ip": "198.18.66.1", "clave": "desconectado", "nombre": "web", "detalle": ""}]}}


def dsl(texto):
    cabecera, cuerpo = texto.split("\n", 1)
    assert cabecera == "GET wazuh-alerts-*/_search"
    return json.loads(cuerpo)


class TestOperador(unittest.TestCase):
    def test_campo_segun_tema(self):
        q = operador.consulta_fw("198.18.64.220", "exposicion", ["100410"], "2026-12-14 06:00", "2026-12-15 06:00")
        f = q["query"]["bool"]["filter"]
        self.assertIn({"term": {"data.dstip": "198.18.64.220"}}, f)        # expuesto: la IP es el destino
        self.assertIn({"term": {"agent.id": "003"}}, f)
        self.assertIn({"terms": {"rule.id": ["100410"]}}, f)
        rango = next(x for x in f if "range" in x)["range"]["timestamp"]
        self.assertEqual((rango["gte"], rango["time_zone"]), ("2026-12-14 06:00", "America/Santiago"))
        q = operador.consulta_fw("198.18.10.117", "salida", [], "a", "b")
        self.assertIn({"term": {"data.srcip": "198.18.10.117"}}, q["query"]["bool"]["filter"])
        self.assertIn({"term": {"rule.groups": "fw_salida"}}, q["query"]["bool"]["filter"])

    def test_elementos_en_orden_y_completos(self):
        bloques = operador.elementos(FW, CRUCE)
        self.assertEqual([b["seccion"] for b in bloques],
                         ["Servidores con patrón de ataque", "Casos graves del firewall",
                          "Servidores con alertas del firewall",
                          "Salud de los servidores", "Salud de los servidores"])
        patron = bloques[0]["consultas"]
        self.assertEqual([c[0] for c in patron], ["Firewall · Indexer", "Agentes · Indexer", "Agentes · API"])
        self.assertIn({"terms": {"rule.id": ["31103"]}}, dsl(patron[1][2])["query"]["bool"]["filter"])
        pend = bloques[2]["consultas"]
        self.assertIn({"terms": {"rule.id": ["100410"]}}, dsl(pend[0][2])["query"]["bool"]["filter"])
        self.assertTrue(bloques[4]["consultas"][0][2].startswith("GET /agents?ip=198.18.66.1&"))
        self.assertIn("5 días seguidos", bloques[2]["contexto"])

    def test_html(self):
        h = operador.html_guia("2026-12-15", FW, CRUCE)
        self.assertIn("Indexer management → Dev Tools", h)
        self.assertIn("2026-12-14 06:00 → 2026-12-15 06:00", h)
        self.assertEqual(h.count("<pre id="), 8)     # 3 patrón + 1 caso + 2 pendiente (sin agente) + 2 salud
        self.assertNotIn("<script>alert", h)

    def test_json_compacto_valido(self):
        texto = operador.texto_indexer(operador.consulta_b("198.18.66.48", "a", "b", ["100332"]))
        self.assertLess(len(texto.splitlines()), 30)
        self.assertEqual(dsl(texto)["query"]["bool"]["filter"][0], {"term": {"agent.ip": "198.18.66.48"}})

    def test_cola_llena_agrupada(self):
        c = {"salud": {"problemas": [{"ip": f"198.18.1.{i}", "clave": "eventos", "nombre": "x"} for i in range(5)]}}
        b = operador.elementos({}, c)
        self.assertEqual(len(b), 1)
        self.assertEqual(len(dsl(b[0]["consultas"][0][2])["query"]["bool"]["filter"][0]["terms"]["agent.ip"]), 5)

    def test_sin_datos(self):
        self.assertIn("no hay elementos", operador.html_guia("F", {"error": "x"}, None))


if __name__ == "__main__":
    unittest.main()
