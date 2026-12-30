"""Pruebas de: varios nodos por clúster, IA externa con seudonimización, patrones desactivados
y reglas propias de la organización en los scripts de Wazuh."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "wazuh"))

import cruce  # noqa: E402
import ia  # noqa: E402
import nodos  # noqa: E402


def _cargar_script(nombre: str, sitio: dict):
    """Carga wazuh/<nombre>.py como módulo nuevo, leyendo `sitio` en vez de /etc/resumidor_wazuh.json."""
    ruta = Path(tempfile.mkdtemp()) / "sitio.json"
    ruta.write_text(json.dumps(sitio))
    fuente = (RAIZ / "wazuh" / f"{nombre}.py").read_text(encoding="utf-8")
    viejo = 'SITIO = "/etc/resumidor_wazuh.json"'
    assert fuente.count(viejo) == 1
    spec = importlib.util.spec_from_loader(f"{nombre}_prueba", loader=None)
    mod = importlib.util.module_from_spec(spec)
    exec(compile(fuente.replace(viejo, f"SITIO = {str(ruta)!r}"), nombre, "exec"), mod.__dict__)
    return mod


class TestNodos(unittest.TestCase):
    def resumen(self, ip, regla, n, nombre, inventario_id):
        return {"version": 1, "generado": "2026-12-10T06:00:00", "desde": "2026-12-09T06:00:00", "horas": 24,
                "leidas": 100, "relevantes": n, "excluidas": {"531": 2}, "errores": {},
                "agentes": {ip: {"nombres": [nombre], "nivel_max": 10, "n": n, "categorias": {"webshell": n},
                                 "alertas": [{"regla": regla, "n": n, "nivel": 10, "ejemplos": ["x"]}]}},
                "inventario": [{"id": inventario_id, "ip": ip, "estado": "active"}]}

    def test_un_nodo_queda_igual(self):
        r = self.resumen("198.18.0.5", "100200", 3, "web1", "001")
        self.assertIs(nodos.combinar_agentes([("master", r)]), r)

    def test_suma_y_combina(self):
        a = self.resumen("198.18.0.5", "100200", 3, "web1", "001")
        b = self.resumen("198.18.0.5", "100200", 2, "web1", "001")
        b["agentes"]["198.18.0.9"] = {"nombres": ["db1"], "nivel_max": 12, "n": 1, "categorias": {"usuarios": 1},
                                      "alertas": [{"regla": "5902", "n": 1, "nivel": 12}]}
        r = nodos.combinar_agentes([("master", a), ("worker1", b)])
        self.assertEqual(r["nodos"], ["master", "worker1"])
        self.assertEqual(r["leidas"], 200)
        self.assertEqual(r["excluidas"]["531"], 4)
        web = r["agentes"]["198.18.0.5"]
        self.assertEqual((web["n"], web["categorias"]["webshell"]), (5, 5))
        self.assertEqual(web["alertas"][0]["n"], 5)                       # la misma regla se suma
        self.assertIn("198.18.0.9", r["agentes"])

    def test_nodo_caido_queda_como_error(self):
        a = self.resumen("198.18.0.5", "100200", 3, "web1", "001")
        r = nodos.combinar_agentes([("master", a), ("worker1", {"error": "ssh: timeout"})])
        self.assertIn("198.18.0.5", r["agentes"])
        self.assertTrue(any("worker1" in k for k in r["errores"]))
        self.assertIn("error", nodos.combinar_agentes([("a", None), ("b", {"error": "x"})]))


class TestSeudonimizar(unittest.TestCase):
    def test_ida_y_vuelta(self):
        texto = "web-prod (198.18.0.5) atacado desde 45.9.20.7; web-prod volvió a 198.18.0.5. Ver web-prod-2."
        oculto, mapa = ia.seudonimizar(texto, ["web-prod", "web-prod-2"])
        for real in ("198.18.0.5", "45.9.20.7", "web-prod"):
            self.assertNotIn(real, oculto)
        self.assertEqual(oculto.count("IP_01"), 2)
        self.assertEqual(ia.restituir(oculto, mapa), texto)

    def test_no_toca_versiones_ni_tecnicas(self):
        oculto, _ = ia.seudonimizar("Técnica T1190 en Apache 2.4.62 sobre 198.18.0.5, versión 1.2.3.4.5", [])
        self.assertIn("T1190", oculto)
        self.assertIn("2.4.62", oculto)                                    # 3 grupos: no es IP
        self.assertIn("1.2.3.4.5", oculto)                                 # 5 grupos: no es IP
        self.assertNotIn("198.18.0.5", oculto)


class TestProveedores(unittest.TestCase):
    def respuesta(self, cuerpo):
        r = mock.Mock(status_code=200)
        r.json.return_value = cuerpo
        r.raise_for_status.return_value = None
        return r

    def test_anthropic(self):
        with mock.patch.object(ia.requests, "post", return_value=self.respuesta(
                {"content": [{"type": "text", "text": "hola"}]})) as post:
            out = ia._llamar({"proveedor": "anthropic", "api_key": "k", "modelo": "claude-opus-5-5"}, "S", "U")
        self.assertEqual(out, "hola")
        url, kw = post.call_args[0][0], post.call_args[1]
        self.assertEqual(url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(kw["headers"]["x-api-key"], "k")
        self.assertEqual(kw["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual((kw["json"]["model"], kw["json"]["system"]), ("claude-opus-5-5", "S"))

    def test_openai_compatible(self):
        with mock.patch.object(ia.requests, "post", return_value=self.respuesta(
                {"choices": [{"message": {"content": "ok"}}]})) as post:
            out = ia._llamar({"proveedor": "openai", "api_key": "k", "modelo": "m", "url": "https://x.example/v1/"},
                             "S", "U")
        self.assertEqual(out, "ok")
        self.assertEqual(post.call_args[0][0], "https://x.example/v1/chat/completions")
        self.assertEqual(post.call_args[1]["headers"]["Authorization"], "Bearer k")


class TestPatronesDesactivados(unittest.TestCase):
    def test_desactivar_un_patron(self):
        fw = {"temas": {"intrusion": {"n": 3, "acc": 3, "primera": "2026-12-10T01:00:00",
                                      "ultima": "2026-12-10T02:00:00"}}}
        b = {"alertas": [{"cat": "webshell", "regla": "100200", "nivel": 12, "n": 1,
                          "primera": "2026-12-10T02:30:00", "ultima": "2026-12-10T02:30:00"}]}
        self.assertIn("P1", [p["id"] for p in cruce.evaluar_patrones(fw, b)])
        with mock.patch.object(cruce, "DESACTIVADOS", {"P1"}):
            self.assertNotIn("P1", [p["id"] for p in cruce.evaluar_patrones(fw, b)])


class TestReglasPropias(unittest.TestCase):
    def test_firewall(self):
        F = _cargar_script("fw_resumen", {"temas_regla": {"200100": "intrusion"}, "grupo_accionable": "mis_acc",
                                          "nivel_accionable": 10, "ignorar_reglas_fw": ["81606"],
                                          "temas_grupo": [["mi_grupo", "malware"]]})
        self.assertEqual(F.tema_de({"id": "200100", "groups": []}), "intrusion")
        self.assertEqual(F.tema_de({"id": "1", "groups": ["mi_grupo"]}), "malware")
        self.assertEqual((F.GRUPO_ACCIONABLE, F.NIVEL_ACCIONABLE), ("mis_acc", 10))
        self.assertIn("81606", F.IGNORAR_REGLAS_FW)

    def test_agentes(self):
        B = _cargar_script("b_resumen", {"categorias_regla": {"300500": "webshell"}, "ignorar_reglas": ["999"],
                                         "nivel_min": 5})
        self.assertEqual(B.CAT_REGLA["300500"], "webshell")
        self.assertIn("999", B.RUIDO_REGLAS)
        self.assertEqual(B.NIVEL_MIN, 5)

    def test_sin_archivo_usa_valores_por_defecto(self):
        B = _cargar_script("b_resumen", {})
        self.assertEqual(B.NIVEL_MIN, 7)


if __name__ == "__main__":
    unittest.main()
