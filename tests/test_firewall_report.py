import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
try:
    import paramiko  # noqa: F401
except ImportError:  # permite correr las pruebas fuera del contenedor
    sys.modules["paramiko"] = types.ModuleType("paramiko")

from firewall_report import FirewallReport  # noqa: E402

BASE = {
    "generado": "2026-12-10 11:00", "desde": "2026-12-09 11:00",
    "total": 10, "accionables": 1, "telemetria": 9,
    "errores": {"lineas_malas": 0, "archivos": []},
    "casos": [], "persistentes": [], "lateral": [],
    "salud": {"ok": True, "ultimo_evento_fw": "2026-12-10 10:59", "minutos_sin_eventos": 1},
}
CASO = {"regla": "100702", "nivel": 10, "tema": "acceso_remoto", "sujeto": "198.18.66.191",
        "zona": "Servidores", "descripcion": "AnyDesk", "n": 3, "ultima": "2026-12-10 09:00",
        "ejemplos": ["AnyDesk -> 64.31.17.54 (United States)"]}


class TestFirewallReport(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(FirewallReport.parse('aviso\n{"total": 3}')["total"], 3)
        self.assertIn("error", FirewallReport.parse(""))
        self.assertIn("error", FirewallReport.parse("no es json"))
        self.assertIn("error", FirewallReport.parse("[1, 2]"))

    def test_has_findings(self):
        self.assertFalse(FirewallReport.has_findings(None))
        self.assertFalse(FirewallReport.has_findings(BASE))
        self.assertTrue(FirewallReport.has_findings(dict(BASE, casos=[CASO])))
        self.assertTrue(FirewallReport.has_findings({"error": "x"}))
        self.assertTrue(FirewallReport.has_findings(dict(BASE, salud={"ok": False})))
        un_dia = [{"tema": "mineria", "sujeto": "1.1.1.1", "dias_seguidos": 1}]
        self.assertFalse(FirewallReport.has_findings(dict(BASE, persistentes=un_dia)))

    def test_html_escapa_datos_de_logs(self):
        malo = dict(CASO, ejemplos=["<script>alert(1)</script>"], descripcion="<img src=x>")
        html = FirewallReport.to_html(dict(BASE, casos=[malo]))
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("198.18.66.191", html)

    def test_html_error(self):
        html = FirewallReport.to_html({"error": "sin sudoers"})
        self.assertIn("sin sudoers", html)

    def test_html_limite_de_casos(self):
        casos = [dict(CASO, sujeto=f"198.18.66.{i}") for i in range(50)]
        html = FirewallReport.to_html(dict(BASE, casos=casos, casos_total=50), max_casos=40)
        self.assertIn("10 casos más", html)
        self.assertNotIn("198.18.66.45", html)


if __name__ == "__main__":
    unittest.main()
