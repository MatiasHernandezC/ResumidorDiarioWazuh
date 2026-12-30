import email
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))
for _m in ("paramiko", "requests"):
    try:
        __import__(_m)
    except ImportError:  # permite correr fuera del contenedor
        sys.modules[_m] = types.ModuleType(_m)

import informe  # noqa: E402
from checks import HealthStatus  # noqa: E402
from notifier import Notifier  # noqa: E402

FW = {
    "generado": "2026-12-10 11:00", "desde": "2026-12-09 11:00", "total": 5, "accionables": 2,
    "telemetria": 3, "casos_total": 1, "errores": {"lineas_malas": 0, "archivos": []},
    "casos": [{"regla": "100377", "nivel": 12, "tema": "exposicion", "sujeto": "198.18.64.220",
               "zona": "DMZ", "descripcion": "Exposición <b>WinRM</b>", "n": 2,
               "ultima": "2026-12-10 10:24", "ejemplos": ["desde 1.2.3.4 a :5985 (política 389)"]}],
    "persistentes": [{"tema": "mineria", "sujeto": "198.18.181.29", "dias_seguidos": 3}],
    "lateral": [], "salud": {"ok": True, "ultimo_evento_fw": "2026-12-10 10:59", "minutos_sin_eventos": 1},
}
PROB = [{"name": "WazuhC", "host": "198.18.12.20", "problems": ["Disco: 80.3 %"]}]
EST = [HealthStatus("WazuhC", "198.18.12.20", True, memory_percentage=50.0, disk_percentage=80.3,
                    load_average=0.0, uptime_minutes=3000)]
UMB = {"disk_percentage": 80}


class TestInforme(unittest.TestCase):
    def test_correo_con_pdf_es_resumen(self):
        h = informe.html_correo("2026-12-10", PROB, EST, FW, UMB, pdf_adjunto=True)
        self.assertIn("cid:" + informe.CID_ENCABEZADO, h)
        self.assertIn("PDF adjunto", h)
        self.assertIn("Requiere atención", h)
        self.assertNotIn("Estado de todos los servidores", h)
        self.assertNotIn("WinRM", h)                 # el detalle va en el PDF
        self.assertIn("198.18.64.220", h)           # nivel 12 en "requiere atención"

    def test_correo_escapa_y_muestra_ia(self):
        fw = dict(FW, casos=[dict(FW["casos"][0], sujeto="<script>x</script>")])
        h = informe.html_correo("2026-12-10", [], EST, fw, UMB, True, analisis_ia="Línea 1\n<img src=x>")
        self.assertNotIn("<script>x", h)
        self.assertNotIn("<img src=x>", h)
        self.assertIn("asistido por IA", h)

    def test_correo_sin_pdf_trae_todo(self):
        h = informe.html_correo("2026-12-10", PROB, EST, FW, UMB, pdf_adjunto=False)
        self.assertIn("Estado de todos los servidores", h)
        self.assertIn("Persistentes", h)
        self.assertIn("0.00", h)                     # carga 0 no es N/A

    def test_pdf_html_tiene_portada_e_indice(self):
        h = informe.html_pdf("2026-12-10", PROB, EST, FW, UMB, ["Unidad <X>"])
        self.assertIn("class=\"portada\"", h)
        self.assertIn("3. Firewall perimetral", h)
        self.assertIn("Unidad &lt;X&gt;", h)


class TestMenosRuido(unittest.TestCase):
    def setUp(self):
        self.srv = {"ip": "198.18.66.1", "fuerte": True, "nombres": ["web1"],
                    "patrones": [{"id": "P3", "nombre": "Pivote"}]}
        self.pers = [{"ip": "198.18.64.220", "fuente": "fw", "clave": "exposicion", "etiqueta": "Exposición",
                      "seguidos": 5}, {"ip": "198.18.66.1", "fuente": "p", "clave": "P3",
                                       "etiqueta": "P3", "seguidos": 2}]

    def cruce(self, persistente):
        ev = {"escalando": [], "nuevos": [], "recurrentes": [], "resueltos": [], "corridas_previas": 3,
              "persistentes": self.pers if persistente else self.pers[:1]}
        if not persistente:
            ev["nuevos"] = [{"ip": "198.18.66.1", "fuente": "p", "clave": "P3"}]
        return {"servidores": [self.srv], "con_patron": 1, "evolucion": ev}

    def test_patron_conocido_no_alarma(self):
        c = self.cruce(persistente=True)
        self.assertIn("sin novedades graves (2 pendientes conocidos)", informe.asunto("F", [], {"x": 1}, c))
        items = informe.atencion([], None, c)
        self.assertEqual(len(items), 1)                       # solo la línea resumen
        self.assertIn("2 servidores con pendientes conocidos", items[0])

    def test_patron_nuevo_alarma(self):
        c = self.cruce(persistente=False)
        self.assertIn("PATRÓN DE ATAQUE NUEVO", informe.asunto("F", [], {"x": 1}, c))
        self.assertIn("P3 Pivote", informe.atencion([], None, c)[0])

    def test_escalada_manda_en_asunto(self):
        c = self.cruce(persistente=True)
        c["evolucion"]["escalando"] = [{"ip": "198.18.66.1"}]
        self.assertTrue(informe.asunto("F", [], {"x": 1}, c).startswith("ESCALADA"))


class TestEnvio(unittest.TestCase):
    def _enviar(self, pdf):
        cfg = {"email": {"recipient": ["a@example.com"], "from_address": "m@example.com",
                         "smtp_server": "smtp.example.com", "use_tls": False},
               "thresholds": UMB, "reports_dir": str(Path(self.tmp) / "reports")}
        n = Notifier(cfg, None)
        with mock.patch("informe.generar_pdf", return_value=pdf), \
                mock.patch("smtplib.SMTP") as smtp:
            smtp.return_value.__enter__.return_value.send_message.return_value = {}
            ok = n._send_consolidated_email(PROB, [], EST, FW)
            msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        return ok, email.message_from_bytes(msg.as_bytes())

    def setUp(self):
        import tempfile
        self._td = tempfile.TemporaryDirectory()
        self.tmp = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def test_mensaje_con_logo_y_pdf(self):
        ok, m = self._enviar(b"%PDF-1.7 falso")
        self.assertTrue(ok)
        tipos = [p.get_content_type() for p in m.walk()]
        self.assertIn("image/png", tipos)
        self.assertIn("application/pdf", tipos)
        self.assertIn("REPORTE FIREWALL", m["Subject"])
        self.assertEqual(len(list((Path(self.tmp) / "reports").glob("informe_diario_*.pdf"))), 1)

    def test_adjunta_guia_operador(self):
        ok, m = self._enviar(b"%PDF-1.7 falso")
        guia = [p for p in m.walk() if p.get_filename() and p.get_filename().startswith("guia_operador_")]
        self.assertEqual(len(guia), 1)
        self.assertEqual(guia[0].get_content_type(), "text/html")
        self.assertIn("Guía del operador", guia[0].get_payload(decode=True).decode("utf-8"))

    def test_sin_pdf_no_adjunta(self):
        ok, m = self._enviar(None)
        self.assertTrue(ok)
        tipos = [p.get_content_type() for p in m.walk()]
        self.assertNotIn("application/pdf", tipos)
        html = next(p for p in m.walk() if p.get_content_type() == "text/html").get_payload(decode=True)
        self.assertIn(b"Estado de todos los servidores", html)


if __name__ == "__main__":
    unittest.main()
