"""Pruebas del motor de excepciones (datos sintéticos)."""
import copy
import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import cruce  # noqa: E402
import excepciones as ex  # noqa: E402
import informe  # noqa: E402
from test_cruce import tema, alerta  # noqa: E402

HOY = date(2026, 12, 11)
IP = "198.18.66.10"


def base(temas, alertas):
    fw = {"por_ip": {IP: {"zona": "Servidores", "servidor": True,
                          "accionables": sum(v.get("acc", 0) for v in temas.values()), "temas": temas}}}
    b = {"agentes": {IP: {"nombres": ["srv"], "nivel_max": 12, "n": len(alertas),
                          "categorias": {a["cat"]: 1 for a in alertas}, "alertas": alertas}},
         "inventario": []}
    return fw, b


def exc(**k):
    d = {"id": "x", "ip": IP, "motivo": "prueba", "autor": "QA", "vence": "2027-01-31"}
    d.update(k)
    return d


class TestExcepciones(unittest.TestCase):
    def cruzar(self, entradas, fw, b):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            import yaml
            yaml.safe_dump({"excepciones": entradas}, f, allow_unicode=True)
        try:
            return ex.cruzar_con_excepciones(cruce, fw, b, f.name, HOY)
        finally:
            os.unlink(f.name)

    def caso_p2(self, destinos=("4.228.31.150:22 (Brazil)",)):
        return base({"salida": tema(acc=2, ej=destinos)}, [alerta("100620", "webshell", 12)])

    def test_sin_excepcion_es_fuerte(self):
        fw, b = self.caso_p2()
        self.assertEqual(self.cruzar([], fw, b)["con_patron"], 1)

    def test_excepcion_por_destino_quita_el_patron(self):
        fw, b = self.caso_p2()
        c = self.cruzar([exc(tema="salida", destino=["4.228.31.150"])], fw, b)
        self.assertEqual(c["con_patron"], 0)
        act = c["excepciones"]["activas"][0]
        self.assertEqual((act["suprimidos"], act["ips"]), (3, [IP]))

    def test_destino_parcial_no_suprime(self):
        fw, b = self.caso_p2(("4.228.31.150:22 (Brazil)", "45.9.9.9:4444 (Russia)"))
        c = self.cruzar([exc(tema="salida", destino="4.228.31.150")], fw, b)
        self.assertEqual(c["con_patron"], 1)          # hay un destino no cubierto
        self.assertEqual(c["excepciones"]["activas"][0]["suprimidos"], 0)

    def test_destino_por_red_y_texto(self):
        self.assertTrue(ex._calza_destino("AnyDesk -> 64.31.17.54 (United States)", ["64.31.17.0/24"]))
        self.assertTrue(ex._calza_destino("archive.ubuntu.com", ["ubuntu.com"]))
        self.assertFalse(ex._calza_destino("45.9.9.9:22", ["4.228.31.150"]))

    def test_excepcion_por_regla_del_agente(self):
        fw, b = self.caso_p2()
        c = self.cruzar([exc(regla="100620")], fw, b)
        self.assertEqual(c["con_patron"], 0)

    def test_no_modifica_los_originales(self):
        fw, b = self.caso_p2()
        fw0, b0 = copy.deepcopy(fw), copy.deepcopy(b)
        self.cruzar([exc(tema="salida"), exc(id="y", regla="100620")], fw, b)
        self.assertEqual((fw, b), (fw0, b0))

    def test_otra_ip_no_se_afecta(self):
        fw, b = self.caso_p2()
        c = self.cruzar([exc(ip="198.18.66.11", tema="salida")], fw, b)
        self.assertEqual(c["con_patron"], 1)

    def test_vencida_no_se_aplica_y_se_avisa(self):
        fw, b = self.caso_p2()
        c = self.cruzar([exc(tema="salida", vence="2026-12-01")], fw, b)
        self.assertEqual(c["con_patron"], 1)
        self.assertEqual(c["excepciones"]["vencidas"][0]["id"], "x")
        self.assertIn("vencidas", " ".join(informe.atencion([], None, c)))

    def test_por_vencer(self):
        r = ex.cargar_desde([exc(tema="salida", vence="2026-12-20")], HOY)
        self.assertEqual(len(r["por_vencer"]), 1)
        self.assertEqual(len(r["activas"]), 1)

    def test_validaciones(self):
        casos = {
            "sin alcance": exc(),
            "red amplia": exc(ip="198.18.0.0/16", tema="salida"),
            "ip mala": exc(ip="no-ip", tema="salida"),
            "sin motivo": exc(tema="salida", motivo=""),
            "campo raro": exc(tema="salida", ignorar_todo=True),
            "destino sin tema": exc(regla="1", destino="1.1.1.1"),
            "más de un año": exc(tema="salida", vence="2028-06-01"),
            "fecha mala": exc(tema="salida", vence="pronto"),
        }
        for nombre, e in casos.items():
            r = ex.cargar_desde([e], HOY)
            self.assertEqual(r["activas"], [], nombre)
            self.assertEqual(len(r["errores"]), 1, nombre)

    def test_id_repetido(self):
        r = ex.cargar_desde([exc(tema="salida"), exc(tema="lateral")], HOY)
        self.assertEqual(len(r["activas"]), 1)
        self.assertIn("repetido", r["errores"][0])

    def test_archivo_ausente_o_roto(self):
        self.assertEqual(ex.cargar("/no/existe.yml", HOY)["activas"], [])
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write("excepciones: [ : : ")
        try:
            self.assertEqual(len(ex.cargar(f.name, HOY)["errores"]), 1)
        finally:
            os.unlink(f.name)

    def test_seccion_pdf(self):
        fw, b = self.caso_p2()
        c = self.cruzar([exc(tema="salida", motivo="git <pull>")], fw, b)
        h = informe.seccion_excepciones(c)
        self.assertIn("git &lt;pull&gt;", h)
        self.assertIn("<td>3</td>", h)
        self.assertIn("Excepciones aplicadas", informe.html_pdf("2026-12-11", [], [], fw, {}, ["QA"], c))

    def test_ejemplo_del_repo_es_valido(self):
        ruta = os.path.join(os.path.dirname(__file__), "..", "excepciones.yml")
        self.assertEqual(ex.cargar(ruta, HOY)["errores"], [])


if __name__ == "__main__":
    unittest.main()
