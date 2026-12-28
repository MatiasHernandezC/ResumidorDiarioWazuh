"""Pruebas del historial diario (datos sintéticos, base SQLite temporal)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import cruce  # noqa: E402
import historial  # noqa: E402
import informe  # noqa: E402
from test_cruce import tema, alerta  # noqa: E402

A, B_IP = "198.18.66.10", "198.18.66.20"


def dia(fecha, fw_temas=None, b_alertas=None):
    """Resúmenes mínimos de un día: fw_temas {ip: {tema: acc}}, b_alertas {ip: [cat]}."""
    fw = {"generado": f"{fecha} 06:00", "por_ip": {}}
    for ip, temas in (fw_temas or {}).items():
        fw["por_ip"][ip] = {"zona": "Servidores", "servidor": not ip.startswith("10."),
                            "accionables": sum(temas.values()),
                            "temas": {t: tema(acc=acc, primera=f"{fecha} 01:00", ultima=f"{fecha} 05:00")
                                      for t, acc in temas.items()}}
    b = {"agentes": {}, "inventario": []}
    for ip, cats in (b_alertas or {}).items():
        b["agentes"][ip] = {"nombres": [f"srv-{ip[-2:]}"], "nivel_max": 12, "n": len(cats),
                            "categorias": {c: 1 for c in cats},
                            "alertas": [alerta("1", c, 12, primera=f"{fecha} 02:00", ultima=f"{fecha} 03:00")
                                        for c in cats]}
    return fw, b


class TestTipo(unittest.TestCase):
    def test_tipo(self):
        self.assertEqual(historial.tipo_de("10.0.97.1", False), "usuario")
        self.assertEqual(historial.tipo_de("198.18.119.91", False), "servidor")   # backbone/gestión
        self.assertEqual(historial.tipo_de("198.18.66.1", True), "servidor")


class TestHistorial(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)

    def tearDown(self):
        os.unlink(self.db)

    def correr(self, fecha, **k):
        fw, b = dia(fecha, **k)
        c = cruce.cruzar(fw, b)
        return historial.actualizar(self.db, fw, b, c)

    def test_primer_dia_todo_nuevo_sin_previos(self):
        ev = self.correr("2026-12-10", fw_temas={A: {"exposicion": 2}})
        self.assertEqual((ev["corridas_previas"], len(ev["nuevos"])), (0, 1))
        self.assertEqual(informe.estado_de(ev, A, "fw", "exposicion"), "")   # sin historial no se marca

    def test_persistente_cuenta_dias_seguidos(self):
        for d in ("2026-12-10", "2026-12-11", "2026-12-12"):
            ev = self.correr(d, fw_temas={A: {"exposicion": 2}})
        p = ev["persistentes"][0]
        self.assertEqual((p["seguidos"], p["dias"], p["desde"]), (3, 3, "2026-12-10"))
        self.assertEqual(informe.estado_de(ev, A, "fw", "exposicion"), "día 3")

    def test_nuevo_resuelto_y_reaparece(self):
        self.correr("2026-12-10", fw_temas={A: {"salida": 1}})
        ev = self.correr("2026-12-11", fw_temas={B_IP: {"acceso_remoto": 1}})
        self.assertEqual([x["ip"] for x in ev["nuevos"]], [B_IP])
        self.assertEqual([x["ip"] for x in ev["resueltos"]], [A])
        ev = self.correr("2026-12-12", fw_temas={A: {"salida": 1}})
        self.assertEqual([x["ip"] for x in ev["recurrentes"]], [A])
        self.assertEqual(informe.estado_de(ev, A, "fw", "salida"), "reaparece")

    def test_solo_senales_accionables(self):
        ev = self.correr("2026-12-10", fw_temas={A: {"exposicion": 0, "navegacion": 3}},
                         b_alertas={A: ["web_exito", "puertos"]})
        self.assertEqual(ev["nuevos"], [])

    def test_escalada_en_el_tiempo(self):
        # día 1: expuesto (Entrega); día 3: webshell + salida (Instalación/C2) -> escalando
        self.correr("2026-12-10", fw_temas={A: {"exposicion": 1}})
        self.correr("2026-12-11", fw_temas={A: {"exposicion": 1}})
        ev = self.correr("2026-12-13", fw_temas={A: {"exposicion": 1, "salida": 2}}, b_alertas={A: ["webshell"]})
        esc = ev["escalando"][0]
        self.assertEqual((esc["ip"], esc["etapa_antes"], esc["etapa_hoy"]), (A, 3, 6))
        self.assertEqual([p["fecha"] for p in esc["linea"]], ["2026-12-10", "2026-12-11", "2026-12-13"])
        self.assertIn("escaló a", " ".join(informe.atencion([], None, {"servidores": [], "evolucion": ev})))

    def test_sin_historial_previo_no_es_escalada(self):
        ev = self.correr("2026-12-10", fw_temas={A: {"salida": 2}}, b_alertas={A: ["webshell"]})
        self.assertEqual(ev["escalando"], [])

    def test_misma_fecha_no_duplica(self):
        self.correr("2026-12-10", fw_temas={A: {"salida": 1}})
        ev = self.correr("2026-12-10", fw_temas={A: {"salida": 1}})
        self.assertEqual((ev["corridas_previas"], len(ev["nuevos"])), (0, 1))

    def test_falla_no_interrumpe(self):
        fw, b = dia("2026-12-10", fw_temas={A: {"salida": 1}})
        self.assertIsNone(historial.actualizar("/no/existe/x.db", fw, b, cruce.cruzar(fw, b)))

    def test_correo_y_pdf_con_evolucion(self):
        for d in ("2026-12-10", "2026-12-11"):
            fw, b = dia(d, fw_temas={A: {"exposicion": 1}})
            c = cruce.cruzar(fw, b)
            c["evolucion"] = historial.actualizar(self.db, fw, b, c)
        correo = informe.html_correo("2026-12-11", [], [], fw, {}, True, c)
        self.assertIn("Evolución respecto de días anteriores", correo)
        self.assertIn("Persistentes", correo)
        self.assertNotIn("Análisis alertas con Cyber Kill Chain", correo)
        pdf = informe.html_pdf("2026-12-11", [], [], fw, {}, ["QA"], c)
        self.assertIn("Persistentes sin resolver", pdf)
        self.assertLess(pdf.index("Evolución: nuevo"), pdf.index("Referencia: Kill Chain"))


if __name__ == "__main__":
    unittest.main()
