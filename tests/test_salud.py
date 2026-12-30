import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import informe  # noqa: E402
import salud  # noqa: E402


def alerta(regla, n=1, ultima="2026-12-15 01:00", ejemplos=()):
    return {"regla": regla, "nivel": 12, "cat": "recursos", "descripcion": "x", "n": n,
            "primera": ultima, "ultima": ultima, "ejemplos": list(ejemplos)}


def resumen_b(generado="2026-12-15 02:00", agentes=None, inventario=None):
    return {"generado": generado, "agentes": agentes or {}, "inventario": inventario or []}


class TestSalud(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)

    def tearDown(self):
        os.remove(self.db)

    def test_oom_con_proceso(self):
        b = resumen_b(agentes={"198.18.66.48": {"nombres": ["wp1"], "alertas": [alerta(
            "100332", 5, ejemplos=["kernel: Out of memory: Killed process 2681 (mysqld) total-vm"])]}})
        p = salud.problemas(b)
        self.assertEqual([(x["ip"], x["clave"], x["detalle"]) for x in p], [("198.18.66.48", "memoria", "mysqld")])

    def test_snap_lleno_no_cuenta(self):
        b = resumen_b(agentes={"198.18.10.65": {"nombres": ["build01"], "alertas": [alerta(
            "531", 24, ejemplos=["ossec: output: 'df -P': /dev/loop0 65280 65280 0 100% /snap/core20"])]}})
        self.assertEqual(salud.problemas(b), [])

    def test_viejo_fuera_de_ventana(self):
        b = resumen_b(agentes={"198.18.66.210": {"nombres": ["app02"], "alertas": [
            alerta("100332", ultima="2026-12-13 16:17")]}})
        self.assertEqual(salud.problemas(b), [])

    def test_desconectado_y_dias_seguidos(self):
        inv = [{"id": "001", "nombre": "web", "ip": "198.18.66.1", "estado": "active"},
               {"id": "002", "nombre": "db", "ip": "198.18.66.2", "estado": "active"}]
        oom = {"198.18.66.2": {"nombres": ["db"], "alertas": [alerta("100332", ultima="2026-12-14 01:00")]}}
        salud.resumir(resumen_b("2026-12-14 02:00", oom, inv), self.db, guardar=True)
        inv[0]["estado"] = "disconnected"
        oom["198.18.66.2"]["alertas"][0]["ultima"] = "2026-12-15 01:00"
        r = salud.resumir(resumen_b("2026-12-15 02:00", oom, inv), self.db, guardar=True)
        por = {x["clave"]: x for x in r["problemas"]}
        self.assertEqual(por["desconectado"]["ip"], "198.18.66.1")
        self.assertEqual(por["desconectado"]["seguidos"], 1)
        self.assertEqual(por["memoria"]["seguidos"], 2)
        self.assertEqual(r["desconectados_total"], 1)
        # correo: lo nuevo en detalle (y en el asunto), lo repetido resumido
        c = {"servidores": [], "salud": r}
        texto = " ".join(informe.atencion([], None, c))
        self.assertIn("Agente desconectado", texto)
        self.assertIn("1 problemas de salud conocidos", texto)
        self.assertTrue(informe.asunto("F", [], {"x": 1}, c).startswith("SALUD: 1 SERVIDOR"))
        self.assertIn("Memoria agotada (1)", informe.seccion_salud(c))

    def test_calidad_datos(self):
        b = resumen_b(inventario=[])
        b.update(leidas=0, horas=48, errores={"lineas_malas": 0})
        avisos = salud.calidad_datos(b, {"generado": "2026-12-15 09:00"})
        self.assertEqual(len(avisos), 3)              # sin lecturas, sin inventario, desfase de 7 h
        c = {"servidores": [], "avisos_datos": avisos}
        self.assertIn("Datos incompletos", informe.atencion([], None, c)[0])
        self.assertTrue(informe.asunto("F", [], {"x": 1}, c).endswith("(datos incompletos)"))
        self.assertIn("Wazuh de agentes sin datos", salud.calidad_datos({"error": "timeout"})[0])

    def test_sin_datos_b_no_rompe(self):
        r = salud.resumir({"error": "timeout"}, self.db, guardar=True)
        self.assertEqual(r["problemas"], [])
        self.assertIn("Sin datos de salud", informe.seccion_salud({"salud": r}))


if __name__ == "__main__":
    unittest.main()
