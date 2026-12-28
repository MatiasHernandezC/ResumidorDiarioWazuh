"""Pruebas del resumen semanal (datos sintéticos, base temporal)."""
import os
import sys
import tempfile
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import cruce  # noqa: E402
import historial  # noqa: E402
import semanal  # noqa: E402
from test_historial import dia  # noqa: E402

A, B, C = "198.18.66.10", "198.18.66.20", "198.18.66.30"


def fechas(desde, n):
    d = date.fromisoformat(desde)
    return [(d + timedelta(days=i)).isoformat() for i in range(n)]


class TestSemanal(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        # semana previa (01-07): A expuesto todos los días; B con acceso remoto los 3 últimos
        # semana (08-14): A sigue; B se resuelve el 10; C aparece el 12 y escala el 14
        for f in fechas("2026-12-01", 14):
            temas = {A: {"exposicion": 1}}
            b_al = {}
            if "2026-12-05" <= f <= "2026-12-09":
                temas[B] = {"acceso_remoto": 2}
            if f >= "2026-12-12":
                temas[C] = {"exposicion": 1}
            if f == "2026-12-14":
                temas[C]["salida"] = 3
                b_al = {C: ["webshell"]}
            fw, b = dia(f, fw_temas=temas, b_alertas=b_al)
            historial.actualizar(self.db, fw, b, cruce.cruzar(fw, b))
        self.d = semanal.datos(self.db, "2026-12-14")

    def tearDown(self):
        os.unlink(self.db)

    def test_rango(self):
        self.assertEqual(self.d["semana"], ("2026-12-08", "2026-12-14"))
        self.assertEqual(self.d["previa"], ("2026-12-01", "2026-12-07"))
        self.assertEqual(len(self.d["corridas"]), 7)

    def test_abiertas_por_antiguedad(self):
        primera = self.d["abiertas"][0]
        self.assertEqual((primera["ip"], primera["desde"], primera["antiguedad"]), (A, "2026-12-01", 14))
        self.assertIn(C, {x["ip"] for x in self.d["abiertas"]})
        self.assertNotIn(B, {x["ip"] for x in self.d["abiertas"]})

    def test_resueltas_con_duracion(self):
        r = [x for x in self.d["resueltas"] if x["ip"] == B][0]
        self.assertEqual((r["desde"], r["hasta"], r["duracion"]), ("2026-12-05", "2026-12-09", 5))

    def test_escalada_de_la_semana(self):
        esc = self.d["escaladas"]
        self.assertEqual([(x["ip"], x["fecha"]) for x in esc], [(C, "2026-12-14")])

    def test_nuevas_solo_las_de_la_semana(self):
        self.assertEqual({x["ip"] for x in self.d["nuevas"]}, {C})

    def test_attack_acumula_dias(self):
        t = self.d["tecnicas"]
        self.assertEqual((len(t["T1133"]["ips"]), len(t["T1133"]["dias"])), (2, 7))   # A y C, 7 días
        self.assertIn("T1505.003", t)

    def test_sin_agente_para_pedir_instalacion(self):
        self.assertEqual(self.d["sin_agente"][0]["ip"], A)          # 7 días con alertas
        self.assertEqual(len(self.d["sin_agente"][0]["dias"]), 7)

    def test_destinos_compartidos(self):
        temas = {A: {"salida": 1}, B: {"salida": 1}, C: {"salida": 1}}
        fw, b = dia("2026-12-14", fw_temas=temas)
        fw["por_ip"][A]["temas"]["salida"]["ejemplos"] = ["45.9.20.108:5004 (Japan)"]
        fw["por_ip"][B]["temas"]["salida"]["ejemplos"] = ["45.9.20.69:5004 (Japan)", "8.8.8.8:53 (US)"]
        fw["por_ip"][C]["temas"]["salida"]["ejemplos"] = ["45.9.9.9:4444 (Russia)"]
        historial.actualizar(self.db, fw, b, cruce.cruzar(fw, b))
        d = semanal.datos(self.db, "2026-12-14")
        self.assertEqual([(r["red"], sorted(r["servidores"]), r["puertos"]) for r in d["compartidos"]],
                         [("45.9.20.0/24", [A, B], {"5004"})])
        self.assertIn("misma red externa", " ".join(semanal.en_pocas_palabras(d)))
        self.assertIn("Destinos compartidos", semanal.html_pdf(d, ["QA"]))

    def test_usuarios_van_aparte(self):
        fw, b = dia("2026-12-14", fw_temas={A: {"exposicion": 1}, "10.0.97.169": {"mineria": 3}})
        historial.actualizar(self.db, fw, b, cruce.cruzar(fw, b))
        d = semanal.datos(self.db, "2026-12-14")
        self.assertNotIn("10.0.97.169", {x["ip"] for x in d["abiertas"]})
        self.assertEqual(d["usuarios"], {"Minería": ["10.0.97.169"]})

    def test_resuelta_exige_dos_ausencias(self):
        # una señal que falta solo en el último informe NO es "resuelta"
        for f, temas in (("2026-12-15", {B: {"salida": 1}}), ("2026-12-16", {A: {"exposicion": 1}})):
            fw, b = dia(f, fw_temas=temas)
            historial.actualizar(self.db, fw, b, cruce.cruzar(fw, b))
        d = semanal.datos(self.db, "2026-12-16")
        self.assertNotIn((B, "salida"), {(x["ip"], x["clave"]) for x in d["resueltas"]})

    def test_comparacion_con_semana_previa(self):
        ind = {et: (a, p) for et, a, p, _ in self.d["indicadores"]}
        self.assertEqual(ind["Señales de servidores que dejaron de verse"][0], 1)   # B, desde el 10
        self.assertEqual(ind["Servidores con señales abiertas (al cierre)"], (2, 2))

    def test_documentos(self):
        pdf = semanal.html_pdf(self.d, ["QA"])
        for s in ("Resumen semanal", "Pendientes en servidores", "MITRE ATT&amp;CK de la semana",
                  "Escaladas en la Kill Chain", "Servidores sin agente con alertas", "T1133"):
            self.assertIn(s, pdf)
        correo = semanal.html_correo(self.d)
        self.assertIn("servidores que escalaron", correo)
        self.assertIn("En pocas palabras", correo)
        self.assertIn("desde hace 14 días", correo)

    def test_semana_sin_datos(self):
        d = semanal.datos(self.db, "2027-03-01")
        self.assertEqual((d["abiertas"], d["corridas"]), ([], []))
        self.assertIn("No quedan señales abiertas", semanal.html_pdf(d, ["QA"]))
        self.assertIn("no quedan servidores con alertas", semanal.html_correo(d))


if __name__ == "__main__":
    unittest.main()
