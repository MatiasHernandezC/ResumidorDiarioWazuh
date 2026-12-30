import base64
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "wazuh"))

import configurar as cf  # noqa: E402
import historial  # noqa: E402
import sitio  # noqa: E402

PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 32).decode()
LLAVES = Path(tempfile.mkdtemp())
LLAVE = LLAVES / "resumidor"
LLAVE.write_text("llave de prueba")
os.chmod(LLAVE, 0o600)
Path(str(LLAVE) + ".pub").write_text("ssh-ed25519 AAAAprueba resumidor-wazuh\n")


def datos(**cambios):
    d = {
        "organizacion": {"institucion": "Ciberseguridad Empresa X", "remitente": "Monitor SIEM",
                         "admin_nombre": "Ana Pérez", "admin_correo": "ana@empresa.example",
                         "encargados": "Equipo SOC\nAna Pérez"},
        "correo": {"smtp_server": "smtp.gmail.com", "smtp_port": "587", "use_tls": True,
                   "usuario": "alertas@empresa.example", "password": "abcd efgh 'x\" #1",
                   "remitente_correo": "", "destinatarios": ["ana@empresa.example", "soc@empresa.example"]},
        "wazuh": {"topologia": "dos", "agente_firewall": "005", "llave": str(LLAVE),
                  "fw": {"host": "192.0.2.20", "usuario": "monitoreo", "puerto": "22", "servicios": "wazuh-manager"},
                  "agentes": {"host": "wazuh-agentes.empresa.example", "usuario": "monitoreo", "puerto": 2222,
                              "servicios": "wazuh-manager, wazuh-indexer"}},
        "red": {"redes_propias": "203.0.113.0/24\n172.20.0.0/16", "redes_usuarios": "10.0.0.0/8",
                "zonas_servidores": "DMZ, VLAN_PROD", "ips_ignorar_40112": ""},
        "programacion": {"hora_envio": "07:30", "hasta": "09:00", "zona_horaria": "America/Bogota"},
        "informe": {"pdf": True, "guia_operador": False, "retencion_dias": "90"},
        "ia": {"modo": "local", "modelo_local": "qwen2.5:3b"},
    }
    for ruta, valor in cambios.items():
        sec, *resto = ruta.split("__")
        if not resto:                                # sección completa: datos(ia={...})
            d[sec] = valor
            continue
        destino = d[sec]
        for k in resto[:-1]:
            destino = destino[k]
        destino[resto[-1]] = valor
    return cf.normalizar(d)


class TestValidar(unittest.TestCase):
    def test_datos_correctos(self):
        self.assertEqual(cf.validar(datos()), {})

    def test_errores_por_campo(self):
        casos = {
            "red.redes_propias": datos(red__redes_propias="203.0.113.0/33"),
            "wazuh.fw.usuario": datos(wazuh__fw__usuario="root ALL=(ALL) ALL"),       # inyección en sudoers
            "organizacion.remitente": datos(organizacion__remitente="X\r\nBcc: otro@x.com"),
            "programacion.hasta": datos(programacion__hasta="07:00"),
            "programacion.hora_envio": datos(programacion__hora_envio="05:00", programacion__hasta="09:00"),
            "programacion.zona_horaria": datos(programacion__zona_horaria="Marte/Olimpo"),
            "correo.destinatarios": datos(correo__destinatarios="no-es-correo"),
            "wazuh.agentes.host": datos(wazuh__agentes__host="-oProxyCommand=x"),     # opción de ssh disfrazada
            "wazuh.agente_firewall": datos(wazuh__agente_firewall="3"),
            "correo.smtp_port": datos(correo__smtp_port="465"),                       # la app usa STARTTLS
            "wazuh.agentes.usuario": datos(wazuh__agentes__usuario="root"),
            "red.zonas_servidores": datos(red__zonas_servidores=""),
            "red.redes_usuarios": datos(red__redes_usuarios="203.0.113.0/24"),           # igual a una propia
            "wazuh.llave": datos(wazuh__llave=str(LLAVES / "no-existe")),
            "organizacion.admin_correo": datos(organizacion__admin_correo=""),
        }
        for campo, d in casos.items():
            self.assertIn(campo, cf.validar(d), campo)

    def test_mismo_host_sin_marcar(self):
        d = datos(wazuh__agentes__host="192.0.2.20", wazuh__agentes__puerto="22")
        self.assertIn("wazuh.agentes.host", cf.validar(d))
        self.assertNotIn("wazuh.agentes.host", cf.validar(datos(wazuh__topologia="uno")))

    def test_llave_publica(self):
        self.assertIn("wazuh.llave", cf.validar(datos(wazuh__llave=str(LLAVE) + ".pub")))

    def test_avisos_no_bloquean(self):
        d = datos(correo__remitente_correo="otro@gmail.com", informe__retencion_dias="7")
        os.chmod(LLAVE, 0o644)
        self.addCleanup(os.chmod, LLAVE, 0o600)
        campos = {c for c, _ in cf.advertir(d)}
        self.assertEqual(cf.validar(d), {})
        self.assertTrue({"correo.password", "correo.remitente_correo", "wazuh.llave",
                         "informe.retencion_dias"} <= campos)
        bien = {c for c, _ in cf.advertir(datos(correo__password="abcd efgh ijkl mnop"))}
        self.assertNotIn("correo.password", bien)                          # formato de Google: sin aviso

    def test_encargados_con_coma(self):
        self.assertEqual(datos(organizacion__encargados="Pérez, Ana\nSOC")["organizacion"]["encargados"],
                         ["Pérez, Ana", "SOC"])

    def test_password_puede_mantenerse(self):
        d = datos(correo__password="")
        self.assertIn("correo.password", cf.validar(d))
        self.assertNotIn("correo.password", cf.validar(d, hay_password=True))

    def test_encabezado_debe_ser_png(self):
        d = datos(); d["encabezado_png"] = base64.b64encode(b"GIF89a....").decode()
        self.assertIn("encabezado", cf.validar(d))
        d["encabezado_png"] = "data:image/png;base64," + PNG
        self.assertEqual(cf.validar(d), {})


class TestGenerar(unittest.TestCase):
    def setUp(self):
        self.archivos = cf.generar(datos())
        self.cfg = yaml.safe_load(self.archivos["config.yml"])

    def test_config_completa(self):
        c = self.cfg
        self.assertEqual(c["email"]["password"], "${EMAIL_PASSWORD}")               # el secreto no va aquí
        self.assertEqual(c["email"]["recipient"], ["ana@empresa.example", "soc@empresa.example"])
        self.assertEqual([s["name"] for s in c["servers"]], ["WazuhFirewall", "WazuhAgentes"])
        self.assertEqual(c["servers"][1]["port"], 2222)
        self.assertEqual(c["servers"][1]["services"], ["wazuh-manager", "wazuh-indexer"])
        self.assertEqual(c["servers"][0]["ssh_key_path"], cf.LLAVE_CONTENEDOR)
        self.assertEqual(c["firewall_report"]["server"], "WazuhFirewall")
        self.assertEqual(c["agent_report"]["server"], "WazuhAgentes")
        self.assertEqual(c["report"]["encargados"], ["Ana Pérez", "Equipo SOC"])    # sin duplicar al admin
        self.assertEqual(c["report"]["retencion_dias"], 90)
        self.assertFalse(c["report"]["guia_operador"])
        self.assertEqual(c["ia"]["modelo"], "qwen2.5:3b")
        self.assertEqual(c["sitio"]["redes_propias"], ["203.0.113.0/24", "172.20.0.0/16"])
        self.assertEqual(c["sitio"]["agente_firewall"], "005")

    def test_env_conserva_la_password_exacta(self):
        env = Path(tempfile.mkdtemp()) / ".env"
        env.write_text(self.archivos[".env"])
        leido = cf._leer_env(env)
        self.assertEqual(leido["EMAIL_PASSWORD"], "abcd efgh 'x\" #1")
        self.assertEqual(leido["EMAIL_ADDRESS"], "alertas@empresa.example")           # remitente = usuario
        self.assertEqual((leido["SSH_DIR"], leido["SSH_KEY"]), (str(LLAVES), "resumidor"))
        try:
            from dotenv import dotenv_values
        except ImportError:
            return
        self.assertEqual(dotenv_values(env)["EMAIL_PASSWORD"], "abcd efgh 'x\" #1")

    def test_archivos_de_despliegue(self):
        a = self.archivos
        sitio_json = json.loads(a["despliegue/resumidor_wazuh.json"])
        self.assertEqual(sitio_json["redes_propias"], ["203.0.113.0/24", "172.20.0.0/16"])
        self.assertEqual(sitio_json["agente_firewall"], "005")
        self.assertIn('monitoreo ALL=(root) NOPASSWD: /usr/local/sbin/fw_resumen.py ""', a["despliegue/sudoers-fw_resumen"])
        cron = a["despliegue/crontab.txt"]
        for x in ("HOST_REF=192.0.2.20", "HORA_ENVIO=07:30", "HASTA=09:00", "SMTP=smtp.gmail.com", "informe_diario.sh"):
            self.assertIn(x, cron)
        self.assertIn("scp -P 2222", a["despliegue/PASOS.md"])
        self.assertIn("ollama pull qwen2.5:3b", a["despliegue/PASOS.md"])

    def test_mismo_servidor(self):
        c = yaml.safe_load(cf.generar(datos(wazuh__topologia="uno"))["config.yml"])
        self.assertEqual([s["name"] for s in c["servers"]], ["Wazuh"])
        self.assertEqual(c["firewall_report"]["server"], c["agent_report"]["server"])

    def test_config_generada_carga_en_la_app(self):
        sitio.aplicar(self.cfg)
        self.addCleanup(sitio.aplicar, {"sitio": {"institucion": "Unidad de Monitoreo y Ciberseguridad",
                                                  "agente_firewall": "003", "zona_horaria": "America/Santiago",
                                                  "redes_usuarios": ["10.0.0.0/8"]}})
        import informe
        import operador
        self.assertEqual(informe.PIE_INSTITUCION, "Ciberseguridad Empresa X")
        self.assertEqual(operador.AGENTE_FW, "005")
        self.assertEqual(operador.ZONA_HORARIA, "America/Bogota")
        self.assertEqual(historial.tipo_de("10.1.2.3"), "usuario")
        self.assertEqual(historial.tipo_de("172.20.1.1"), "servidor")


class TestEscribir(unittest.TestCase):
    def test_respaldo_y_permisos(self):
        base = Path(tempfile.mkdtemp())
        (base / ".env").write_text("EMAIL_PASSWORD=vieja\n")
        archivos = {".env": "EMAIL_PASSWORD=nueva\n", "config.yml": "a: 1\n", "despliegue/PASOS.md": "x"}
        escritos = cf.escribir(archivos, base, PNG)
        self.assertIn("assets/encabezado_propio.png", escritos)
        respaldos = list(base.glob(".env.bak-*"))
        self.assertEqual(len(respaldos), 1)
        self.assertEqual(respaldos[0].read_text(), "EMAIL_PASSWORD=vieja\n")
        for rel in (".env", "config.yml", "despliegue/PASOS.md"):
            self.assertEqual(stat.S_IMODE(os.stat(base / rel).st_mode), 0o600, rel)

    def test_password_vacia_mantiene_la_actual(self):
        a = cf.generar(datos(correo__password=""), {"EMAIL_PASSWORD": "guardada"})
        self.assertIn("EMAIL_PASSWORD=guardada", a[".env"])


class TestServidor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cf.Asistente.token = "secreto-de-prueba"
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), cf.Asistente)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def pedir(self, ruta, cuerpo=None, token="secreto-de-prueba"):
        req = urllib.request.Request(self.url + ruta, data=json.dumps(cuerpo).encode() if cuerpo is not None else None,
                                     headers={"X-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def test_exige_token(self):
        self.assertEqual(self.pedir("/", token="otro")[0], 403)
        self.assertEqual(self.pedir("/api/validar", {}, token="")[0], 403)
        codigo, html = self.pedir("/")
        self.assertEqual(codigo, 200)
        self.assertIn("Resumidor Diario Wazuh", html)
        self.assertNotIn("__TOKEN__", html)
        self.assertIn("Antes de empezar", html)
        self.assertIn("linkedin.com/in/matias-hernandez-canales", html)

    def test_requisitos(self):
        codigo, cuerpo = self.pedir("/api/requisitos")
        self.assertEqual(codigo, 200)
        items = json.loads(cuerpo)
        self.assertIn("Python 3.10 o superior", [x["nombre"] for x in items])
        self.assertTrue(all(x["estado"] in ("ok", "mal", "aviso") for x in items))

    def test_estado_no_expone_password(self):
        codigo, cuerpo = self.pedir("/api/estado")
        self.assertEqual(codigo, 200)
        self.assertNotIn("password\": \"", cuerpo.replace('"password": ""', ""))

    def test_validar_responde_errores(self):
        codigo, cuerpo = self.pedir("/api/validar", {"red": {"redes_propias": "no-es-red"}})
        self.assertEqual(codigo, 200)
        self.assertIn("red.redes_propias", json.loads(cuerpo)["errores"])


class TestTopologia(unittest.TestCase):
    def test_nodos_extra_generan_servidores(self):
        d = datos(wazuh__nodos_extra="192.0.2.15\nworker3.empresa.example:2200")
        self.assertEqual(cf.validar(d), {})
        c = yaml.safe_load(cf.generar(d)["config.yml"])
        nombres = [s["name"] for s in c["servers"]]
        self.assertEqual(nombres, ["WazuhFirewall", "WazuhAgentes", "WazuhNodo1", "WazuhNodo2"])
        self.assertEqual(c["agent_report"]["servers"], ["WazuhAgentes", "WazuhNodo1", "WazuhNodo2"])
        self.assertEqual(c["servers"][3]["port"], 2200)
        self.assertEqual(c["servers"][2]["user"], "monitoreo")
        self.assertEqual([n[3] for n in cf.nodos(d)], [["fw_resumen"], ["b_resumen"], ["b_resumen"], ["b_resumen"]])

    def test_un_solo_wazuh_instala_ambos_scripts(self):
        d = datos(wazuh__topologia="uno")
        self.assertEqual(cf.nodos(d)[0][3], ["fw_resumen", "b_resumen"])
        self.assertEqual(d["wazuh"]["agentes"]["host"], "192.0.2.20")

    def test_nodo_invalido_o_repetido(self):
        self.assertIn("wazuh.nodos_extra", cf.validar(datos(wazuh__nodos_extra="-oProxyCommand=x")))
        self.assertIn("wazuh.nodos_extra", cf.validar(datos(wazuh__nodos_extra="192.0.2.20")))   # = firewall
        self.assertIn("wazuh.nodos_extra", cf.validar(datos(wazuh__nodos_extra="192.0.2.15:99999")))

    def test_formato_anterior_mismo_servidor(self):
        d = cf.normalizar({"wazuh": {"mismo_servidor": True, "fw": {"host": "192.0.2.20"}}})
        self.assertEqual(d["wazuh"]["topologia"], "uno")

    def test_falta_llave_publica(self):
        sola = LLAVES / "sin_pub"
        sola.write_text("x")
        self.assertIn(".pub", cf.validar(datos(wazuh__llave=str(sola)))["wazuh.llave"])


class TestIA(unittest.TestCase):
    def externa(self, **extra):
        ia = {"modo": "externa", "proveedor": "anthropic", "modelo_externo": "claude-opus-5-5",
              "api_key": "sk-ant-" + "x" * 30, "seudonimizar": True, "acepto_envio": True}
        ia.update(extra)
        return datos(ia=ia)

    def test_externa_valida_y_genera(self):
        d = self.externa()
        self.assertEqual(cf.validar(d), {})
        a = cf.generar(d)
        self.assertIn("IA_API_KEY=sk-ant-", a[".env"])
        c = yaml.safe_load(a["config.yml"])["ia"]
        self.assertEqual((c["proveedor"], c["modelo"], c["api_key"]), ("anthropic", "claude-opus-5-5", "${IA_API_KEY}"))
        self.assertTrue(c["seudonimizar"])
        self.assertNotIn("sk-ant-", a["config.yml"])                                   # la llave solo en .env

    def test_externa_exige_confirmacion_y_llave(self):
        self.assertIn("ia.acepto_envio", cf.validar(self.externa(acepto_envio=False)))
        self.assertIn("ia.api_key", cf.validar(self.externa(api_key="")))
        self.assertNotIn("ia.api_key", cf.validar(self.externa(api_key=""), hay_api_key=True))
        self.assertIn("ia.api_key", cf.validar(self.externa(api_key="sk ant con espacios xxxxxxxx")))
        self.assertIn("ia.url", cf.validar(self.externa(proveedor="openai", modelo_externo="gpt-x",
                                                        url="http://api.ejemplo.com/v1")))
        self.assertIn("ia.seudonimizar", {c for c, _ in cf.advertir(self.externa(seudonimizar=False))})

    def test_local_y_sin_ia(self):
        self.assertIn("ia.modelo_local", cf.validar(datos(ia={"modo": "local", "modelo_local": "llama-gigante"})))
        c = yaml.safe_load(cf.generar(datos(ia={"modo": "no"}))["config.yml"])["ia"]
        self.assertFalse(c["enabled"])
        self.assertNotIn("IA_API_KEY", cf.generar(datos())[".env"])

    def test_detectar_equipo(self):
        e = cf.detectar_equipo()
        self.assertGreaterEqual(e["cpus"], 1)
        self.assertIn(e["recomendado"], list(cf.MODELOS_LOCALES) + [None])
        self.assertTrue(e["motivo"])


class TestReglas(unittest.TestCase):
    def reglas(self, **extra):
        r = {"personalizar": True, "grupo_accionable": "mis_accionables", "nivel_accionable": "10",
             "fw_temas": {"intrusion": "200100, 200101"}, "fw_ignorar": "81606", "nivel_min": "6",
             "b_categorias": {"webshell": "300500"}, "b_ignorar": "531", "patrones_desactivados": ["P8"]}
        r.update(extra)
        return datos(reglas=r)

    def test_reglas_propias_llegan_a_los_scripts(self):
        d = self.reglas()
        self.assertEqual(cf.validar(d), {})
        a = cf.generar(d)
        s = json.loads(a["despliegue/resumidor_wazuh.json"])
        self.assertEqual(s["temas_regla"], {"200100": "intrusion", "200101": "intrusion"})
        self.assertEqual(s["categorias_regla"], {"300500": "webshell"})
        self.assertEqual((s["grupo_accionable"], s["nivel_accionable"], s["nivel_min"]), ("mis_accionables", 10, 6))
        self.assertEqual((s["ignorar_reglas_fw"], s["ignorar_reglas"]), (["81606"], ["531"]))
        c = yaml.safe_load(a["config.yml"])
        self.assertEqual(c["sitio"]["patrones_desactivados"], ["P8"])
        self.assertEqual(c["sitio"]["grupo_accionable"], "mis_accionables")
        self.assertTrue(c["reglas"]["personalizar"])                          # para recargar en el asistente

    def test_sin_personalizar_no_cambia_nada(self):
        s = json.loads(cf.generar(datos())["despliegue/resumidor_wazuh.json"])
        self.assertNotIn("temas_regla", s)
        self.assertEqual(yaml.safe_load(cf.generar(datos())["config.yml"])["sitio"]["patrones_desactivados"], [])

    def test_ids_invalidos_o_duplicados(self):
        self.assertIn("reglas.fw_temas", cf.validar(self.reglas(fw_temas={"intrusion": "abc"})))
        self.assertIn("reglas.b_categorias", cf.validar(self.reglas(b_categorias={"webshell": "1", "fuga": "1"})))
        self.assertIn("reglas.nivel_min", cf.validar(self.reglas(nivel_min="20")))
        self.assertIn("reglas.patrones_desactivados", cf.validar(self.reglas(patrones_desactivados=["X; rm"])))

    def test_catalogo(self):
        c = cf.catalogo()
        temas = {t["clave"]: t for t in c["fw_temas"]}
        self.assertIn("intrusion", temas)
        self.assertTrue(temas["intrusion"]["cruce"])
        self.assertTrue(temas["intrusion"]["ids"])
        self.assertIn("webshell", {t["clave"] for t in c["b_categorias"]})
        self.assertEqual({p["id"] for p in c["patrones"]} >= {"P1", "P2"}, True)


class TestInstalador(unittest.TestCase):
    def test_script_de_instalacion(self):
        s = cf.script_instalacion("monitoreo", ["fw_resumen", "b_resumen"])
        self.assertTrue(s.startswith("set -euo pipefail"))
        for x in ("visudo -cf", "/etc/sudoers.d/fw_resumen", "-m 0440", "bak-$F", "authorized_keys",
                  "/etc/resumidor_wazuh.json", "useradd", "sudo -n -l /usr/local/sbin/b_resumen.py"):
            self.assertIn(x, s)
        self.assertNotIn("useradd", cf.script_instalacion("monitoreo", ["b_resumen"], crear_usuario=False))
        with self.assertRaises(AssertionError):
            cf.script_instalacion("root; rm -rf /", ["b_resumen"])
        with self.assertRaises(AssertionError):
            cf.script_instalacion("monitoreo", ["otro"])

    def test_script_es_bash_valido(self):
        import shutil
        import subprocess
        if not shutil.which("bash"):
            self.skipTest("sin bash")
        r = subprocess.run(["bash", "-n"], input=cf.script_instalacion("monitoreo", ["b_resumen"]),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_admin(self):
        self.assertIn("password", cf.validar_admin({"usuario": "admin", "metodo": "password"}))
        self.assertIn("usuario", cf.validar_admin({"usuario": "-oX", "metodo": "password", "password": "x"}))
        self.assertEqual(cf.validar_admin({"usuario": "admin", "metodo": "password", "password": "x"}), {})
        self.assertIn("sudo_password", cf.validar_admin({"usuario": "admin", "metodo": "password", "password": "x",
                                                         "sudo_password": "a\nb"}))

    def test_generar_llave(self):
        ruta = Path(tempfile.mkdtemp()) / "nueva"
        import shutil
        if not shutil.which("ssh-keygen"):
            self.skipTest("sin ssh-keygen")
        ok, _ = cf.generar_llave(str(ruta))
        self.assertTrue(ok)
        self.assertTrue(Path(str(ruta) + ".pub").read_text().startswith("ssh-ed25519"))
        self.assertFalse(cf.generar_llave(str(ruta))[0])                  # no sobrescribe
        self.assertFalse(cf.generar_llave(str(ruta) + ".pub")[0])

    def test_trabajo_registra_salida(self):
        import time
        t = cf.Trabajo("prueba").lanzar(lambda tr: (tr.comando(["echo", "hola"]) == 0, "fin"))
        for _ in range(50):
            if t.estado != "ejecutando":
                break
            time.sleep(0.05)
        self.assertEqual(t.estado, "ok")
        self.assertIn("hola", t.json()["salida"])

    def test_cron_recupera_si_el_equipo_estaba_apagado(self):
        lineas = cf.lineas_cron(datos())
        self.assertTrue(lineas[0].startswith("0 6 * * * "))
        self.assertTrue(any(x.startswith("@reboot sleep 180 && ") and x.endswith("--pendiente") for x in lineas))
        self.assertTrue(any(x.startswith("5 7-22 * * * ") and x.endswith("--pendiente") for x in lineas))
        self.assertIn("@reboot", cf.generar(datos())["despliegue/crontab.txt"])

    def test_cron_con_docker_compose(self):
        linea = cf.linea_cron(datos(), "docker compose")
        self.assertIn("DOCKER_COMPOSE='docker compose'", linea)
        self.assertTrue(linea.startswith("0 6 * * * "))


class TestRedesWazuh(unittest.TestCase):
    def test_prefijo_antiguo_y_cidr(self):
        import fw_resumen as F
        self.assertEqual(F._prefijo_a_red("172.20."), "172.20.0.0/16")
        self.assertEqual(F._prefijo_a_red("10."), "10.0.0.0/8")
        self.assertTrue(F.es_propia("198.19.255.1"))        # valor de ejemplo 198.18.0.0/15
        self.assertFalse(F.es_propia("8.8.8.8"))
        self.assertFalse(F.es_propia("no-ip"))


if __name__ == "__main__":
    unittest.main()
