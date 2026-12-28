import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
try:
    import requests  # noqa: F401
except ImportError:  # fuera del contenedor
    sys.modules["requests"] = types.ModuleType("requests")
    sys.modules["requests"].post = None

import ia  # noqa: E402
import cruce  # noqa: E402
import informe  # noqa: E402
from test_cruce import FW, B  # noqa: E402

CFG = {"enabled": True, "url": "http://ollama:11434", "modelo": "qwen2.5:7b", "timeout": 5}
PROB = [{"name": "WazuhC", "host": "198.18.12.20", "problems": ["Disco: 80.3 %"]}]


class Respuesta:
    status_code = 200

    def __init__(self, contenido):
        self.contenido = contenido

    def raise_for_status(self):
        pass

    def json(self):
        return {"message": {"content": self.contenido}}


class TestIA(unittest.TestCase):
    def setUp(self):
        self.fw = dict(FW, accionables=2, casos=[], salud={"ok": True})
        self.c = cruce.cruzar(self.fw, B)

    def test_deshabilitado(self):
        with mock.patch.object(ia.requests, "post") as post:
            self.assertIsNone(ia.analizar({"enabled": False}, PROB, self.fw, self.c))
            post.assert_not_called()

    def test_ok_y_prompt(self):
        with mock.patch.object(ia.requests, "post", return_value=Respuesta("- **198.18.66.191:** revisar")) as post:
            texto = ia.analizar(CFG, PROB, self.fw, self.c)
        self.assertTrue(texto.startswith("- **198.18.66.191:** revisar"))
        cuerpo = post.call_args.kwargs["json"]
        self.assertEqual(post.call_args.args[0], "http://ollama:11434/api/chat")
        self.assertEqual(cuerpo["keep_alive"], 0)
        usuario = cuerpo["messages"][1]["content"]
        self.assertTrue(usuario.startswith("<datos>") and usuario.endswith("</datos>"))
        datos = json.loads(usuario[len("<datos>\n"):-len("\n</datos>")])
        fichas = datos["servidores_prioritarios"]
        self.assertIn("198.18.66.191", [f["ip"] for f in fichas])
        # cada ficha trae solo las técnicas de sus propios patrones
        for f in fichas:
            for p in f["patrones"]:
                self.assertTrue(p["tecnicas"] and p["firewall"] and p["agente"])
                self.assertTrue(all(t.split()[0] in ia.TECNICAS_VALIDAS for t in p["tecnicas"]))
        self.assertNotIn(fichas[0]["ip"], [o["ip"] for o in datos["otros_casos"]])
        self.assertIn("ignóralos", cuerpo["messages"][0]["content"])

    def test_validar_marca_invenciones(self):
        datos = '{"ip":"10.0.0.1","tecnicas":["T1219 Remote Access Software"]}'
        texto, n_ip, n_tec = ia.validar("- 10.0.0.1 usa T1219 y T1021.001; ver 10.0.0.9", datos)
        self.assertEqual((n_ip, n_tec), (1, 1))
        self.assertIn("T1021.001 [no está en los datos]", texto)
        self.assertIn("10.0.0.9 [no está en los datos]", texto)
        self.assertNotIn("10.0.0.1 [", texto)
        self.assertNotIn("T1219 [", texto)

    def test_estructura_la_arma_el_codigo(self):
        ip = [s["ip"] for s in self.c["servidores"] if s["fuerte"]][0]
        crudo = (f"Análisis:\n- **{ip}:** Hipótesis X (T1210). **Para confirmar:** mirar logs. "
                 f"También revisar: 1.2.3.4\n- **{ip}:** repetida\n- **Sin patrones fuertes hoy.**")
        with mock.patch.object(ia.requests, "post", return_value=Respuesta(crudo)):
            texto = ia.analizar(CFG, PROB, self.fw, self.c)
        lineas = texto.splitlines()
        self.assertEqual(sum(1 for l in lineas if ip in l and "Hipótesis" in l), 1)
        self.assertNotIn("repetida", texto)
        self.assertNotIn("Sin patrones", texto)
        self.assertNotIn("1.2.3.4", lineas[0])
        self.assertTrue(lineas[-1].startswith("- **También revisar:**"))

    def test_sin_fichas_no_llama_al_modelo(self):
        c = dict(self.c, servidores=[dict(s, fuerte=False) for s in self.c["servidores"]])
        with mock.patch.object(ia.requests, "post") as post:
            texto = ia.analizar(CFG, PROB, self.fw, c)
        post.assert_not_called()
        self.assertIn("Sin patrones fuertes hoy", texto)

    def test_respuesta_sin_formato_se_omite(self):
        with mock.patch.object(ia.requests, "post", return_value=Respuesta("texto libre sin viñetas")):
            self.assertIsNone(ia.analizar(CFG, PROB, self.fw, self.c))

    def test_modelo_no_descargado(self):
        r = Respuesta("")
        r.status_code = 404
        with mock.patch.object(ia.requests, "post", return_value=r):
            with self.assertLogs("monitor", "ERROR") as logs:
                self.assertIsNone(ia.analizar(CFG, PROB, self.fw, self.c))
        self.assertIn("ollama pull", logs.output[0])

    def test_falla_devuelve_none(self):
        with mock.patch.object(ia.requests, "post", side_effect=OSError("sin conexión")):
            self.assertIsNone(ia.analizar(CFG, PROB, self.fw, self.c))

    def test_tope_de_datos(self):
        enorme = dict(self.fw, casos=[{"nivel": 10, "descripcion": "x" * 5000, "ejemplos": ["y" * 5000]}] * 50)
        self.assertLessEqual(len(ia.construir_datos(PROB, enorme, self.c)), ia.MAX_DATOS)

    def test_seccion_pdf_escapa(self):
        html = informe.seccion_ia("- uno <script>\n- dos")
        self.assertIn("uno &lt;script&gt;</li>", html)
        self.assertIn("dos</li>", html)
        self.assertNotIn("<script>", html)

    def test_markdown_del_modelo(self):
        html = informe.md_a_html("## Resumen\n- **Urgencia:** revisar `66.48`\n1. paso *uno*\nTexto final")
        self.assertIn("<b>Resumen</b>", html)
        self.assertIn("<b>Urgencia:</b> revisar <span class='mono'>66.48</span>", html)
        self.assertIn("paso <i>uno</i>", html)
        self.assertNotIn("**", html)
        self.assertNotIn("## ", html)
        self.assertIn("<p style='margin:0 0 6px'>Texto final</p>", html)
        # la negrita no abre una puerta a HTML: se escapa antes
        self.assertNotIn("<img", informe.md_a_html("- **<img src=x onerror=1>**"))

    def test_correo_renderiza_markdown(self):
        h = informe.html_correo("2026-12-10", [], [], None, {}, True, None,
                                analisis_ia="- **Urgencia:** algo")
        self.assertIn("<b>Urgencia:</b> algo", h)
        self.assertNotIn("**Urgencia", h)


if __name__ == "__main__":
    unittest.main()
