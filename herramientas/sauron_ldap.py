"""SAURON — Active Directory por LDAPS (sin PowerShell), para correr en Linux o en un contenedor.

Entrega exactamente la misma estructura que el script PS_AD de sauron_servicio.py: dominio, política de claves,
usuarios, equipos, grupos privilegiados (con miembros anidados), GPO y registros A de la zona DNS integrada.
También deshabilita y rehabilita cuentas (userAccountControl) para el agente de contención.

Requiere ldap3 (pip install ldap3). Conexión cifrada por LDAPS (636) con bind simple «DOMINIO\\usuario».
"""
import datetime
import re
import ssl
import struct

try:
    import ldap3
    from ldap3.utils.conv import escape_filter_chars
except ImportError:  # sin ldap3 el colector sigue con PowerShell en Windows
    ldap3 = None

EPOCA_FT = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def _sid(b):
    if not b or len(b) < 8:
        return ""
    rev, n = b[0], b[1]
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack("<" + "I" * n, b[8:8 + 4 * n])
    return f"S-{rev}-{auth}" + "".join(f"-{s}" for s in subs)


def _filetime(v):
    """FILETIME (100 ns desde 1601) o datetime de ldap3 -> segundos epoch, o None si no aplica."""
    if v is None or v == []:
        return None
    if isinstance(v, datetime.datetime):
        if v.year <= 1601 or v.year >= 9999:
            return None
        return int(v.replace(tzinfo=v.tzinfo or datetime.timezone.utc).timestamp())
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    if n <= 0 or n >= 9223372036854775807:
        return None
    return int(n / 10_000_000 - 11644473600)


def _gen(v):
    if isinstance(v, datetime.datetime):
        return int(v.replace(tzinfo=v.tzinfo or datetime.timezone.utc).timestamp())
    return None


def _uno(e, k):
    v = e["attributes"].get(k) if isinstance(e, dict) else None
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _txt(e, k):
    v = _uno(e, k)
    return "" if v is None else str(v)


class AD:
    def __init__(self, servidor, usuario, clave, dominio_netbios=None, validar_tls=False, ca=None):
        if ldap3 is None:
            raise RuntimeError("falta ldap3 (pip install ldap3)")
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if validar_tls else ssl.CERT_NONE, ca_certs_file=ca,
                        version=ssl.PROTOCOL_TLS_CLIENT if validar_tls else ssl.PROTOCOL_TLS)
        srv = ldap3.Server(servidor, port=636, use_ssl=True, tls=tls, get_info=ldap3.NONE, connect_timeout=15)
        u = usuario if ("\\" in usuario or "@" in usuario or not dominio_netbios) else f"{dominio_netbios}\\{usuario}"
        self.c = ldap3.Connection(srv, user=u, password=clave, authentication=ldap3.SIMPLE, auto_bind=True,
                                  read_only=False, receive_timeout=120, raise_exceptions=True)
        self.servidor = servidor
        self.c.search("", "(objectClass=*)", search_scope=ldap3.BASE, attributes=["defaultNamingContext"])
        self.nc = str(self.c.entries[0]["defaultNamingContext"])

    def buscar(self, base, filtro, attrs):
        out = []
        for e in self.c.extend.standard.paged_search(base, filtro, search_scope=ldap3.SUBTREE, attributes=attrs, paged_size=1000, generator=True):
            if e.get("type") == "searchResEntry":
                out.append(e)
        return out

    def cerrar(self):
        try:
            self.c.unbind()
        except Exception:
            pass

    # ------------------------------------------------------------------ inventario (igual que PS_AD)
    def inventario(self, extra=()):
        nc = self.nc
        dom = self.buscar(nc, "(objectClass=domainDNS)", ["objectSid", "minPwdLength", "lockoutThreshold", "pwdHistoryLength", "maxPwdAge"])
        dom = next((d for d in dom if d["dn"].lower() == nc.lower()), dom[0] if dom else {"attributes": {}})
        sid_dom = _sid(_uno(dom, "objectSid") if isinstance(_uno(dom, "objectSid"), (bytes, bytearray)) else b"")
        if not sid_dom:
            raw = dom.get("raw_attributes", {}).get("objectSid")
            sid_dom = _sid(raw[0]) if raw else ""
        dn_sam, usuarios = {}, []
        attrs_u = ["sAMAccountName", "displayName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated", "adminCount",
                   "servicePrincipalName", "lockoutTime", "objectSid", "userPrincipalName", "distinguishedName", "title", "department", "mail", "description"]
        for r in self.buscar(nc, "(&(objectCategory=person)(objectClass=user))", attrs_u):
            sam = _txt(r, "sAMAccountName")
            dn_sam[r["dn"]] = sam
            raw = r.get("raw_attributes", {}).get("objectSid")
            sid = _sid(raw[0]) if raw else ""
            spn = r["attributes"].get("servicePrincipalName") or []
            desc = r["attributes"].get("description")
            usuarios.append({"cargo": _txt(r, "title"), "depto": _txt(r, "department"), "correo": _txt(r, "mail"),
                             "desc": (desc[0] if isinstance(desc, list) and desc else (desc or "")),
                             "sam": sam, "nombre": _txt(r, "displayName"), "upn": _txt(r, "userPrincipalName"),
                             "uac": int(_uno(r, "userAccountControl") or 0), "ultimo": _filetime(_uno(r, "lastLogonTimestamp")),
                             "clave": _filetime(_uno(r, "pwdLastSet")), "creado": _gen(_uno(r, "whenCreated")),
                             "admincount": int(_uno(r, "adminCount") or 0), "spn": len(spn) if isinstance(spn, list) else 1,
                             "spns": [str(x) for x in (spn if isinstance(spn, list) else [spn])][:20] if spn else [],
                             "bloqueo": _filetime(_uno(r, "lockoutTime")), "rid": int(sid.split("-")[-1]) if sid else 0})
        equipos = []
        attrs_e = ["name", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "userAccountControl", "whenCreated",
                   "primaryGroupID", "dNSHostName", "description", "managedBy", "location"]
        for r in self.buscar(nc, "(objectCategory=computer)", attrs_e):
            mb = _txt(r, "managedBy")
            desc = r["attributes"].get("description")
            equipos.append({"desc": (desc[0] if isinstance(desc, list) and desc else (desc or "")), "ubic": _txt(r, "location"),
                            "resp": "" if not mb else dn_sam.get(mb, re.sub(r"^CN=", "", mb.split(",")[0], flags=re.I)),
                            "nombre": _txt(r, "name"), "so": _txt(r, "operatingSystem"), "version": _txt(r, "operatingSystemVersion"),
                            "ultimo": _filetime(_uno(r, "lastLogonTimestamp")), "uac": int(_uno(r, "userAccountControl") or 0),
                            "creado": _gen(_uno(r, "whenCreated")), "dc": int(_uno(r, "primaryGroupID") or 0) == 516})
        priv = [f"{sid_dom}-512", f"{sid_dom}-518", f"{sid_dom}-519", f"{sid_dom}-520", f"{sid_dom}-526", f"{sid_dom}-527",
                "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"]
        grupos = []

        def miembros(dn):
            f = f"(&(|(objectCategory=person)(objectCategory=computer))(memberOf:1.2.840.113556.1.4.1941:={escape_filter_chars(dn)}))"
            return [_txt(m, "sAMAccountName") for m in self.buscar(nc, f, ["sAMAccountName"])]
        for s in priv:
            g = self.buscar(nc, f"(&(objectCategory=group)(objectSid={s}))", ["cn", "distinguishedName"])
            if g:
                grupos.append({"nombre": _txt(g[0], "cn"), "sid": s, "privilegiado": True, "miembros": miembros(g[0]["dn"])})
        for n in extra:
            g = self.buscar(nc, f"(&(objectCategory=group)(cn={escape_filter_chars(n)}))", ["cn", "distinguishedName"])
            if g:
                grupos.append({"nombre": n, "sid": "", "privilegiado": False, "miembros": miembros(g[0]["dn"])})
        gpos = len(self.buscar(f"CN=Policies,CN=System,{nc}", "(objectClass=groupPolicyContainer)", ["displayName"]))
        max_age = _uno(dom, "maxPwdAge")
        try:
            if isinstance(max_age, datetime.timedelta):
                vig = abs(max_age.days)
            else:
                vig = int(abs(int(max_age)) / 10_000_000 / 86400)
        except (TypeError, ValueError):
            vig = -1
        politica = {"largo_min": int(_uno(dom, "minPwdLength") or 0), "umbral_bloqueo": int(_uno(dom, "lockoutThreshold") or 0),
                    "historial": int(_uno(dom, "pwdHistoryLength") or 0), "vigencia_dias": vig}
        dominio = re.sub(r",", ".", re.sub(r"DC=", "", nc, flags=re.I))
        dns = []
        for base in (f"DC=DomainDnsZones,{nc}", f"CN=MicrosoftDNS,CN=System,{nc}"):
            try:
                nodos = self.buscar(base, "(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))", ["name", "dnsRecord", "distinguishedName"])
            except Exception:
                continue
            for r in nodos:
                n = _txt(r, "name")
                zona = re.sub(r"^DC=", "", r["dn"].split(",")[1], flags=re.I) if "," in r["dn"] else ""
                if zona.lower() != dominio.lower() or re.match(r"^[@_]|.*\.|^(DomainDnsZones|ForestDnsZones)$", n):
                    continue
                for b in r.get("raw_attributes", {}).get("dnsRecord", []):
                    if len(b) >= 28 and struct.unpack("<H", b[2:4])[0] == 1:
                        dns.append({"n": n, "ip": ".".join(str(x) for x in b[24:28]), "ts": struct.unpack("<I", b[20:24])[0]})
        return {"dominio": dominio, "sid": sid_dom, "servidor": self.servidor, "politica": politica, "gpos": gpos,
                "usuarios": usuarios, "equipos": equipos, "grupos": grupos, "dns": dns}

    # ------------------------------------------------------------------ contención de cuentas
    def cambiar_estado_cuenta(self, sam, deshabilitar=True):
        f = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter_chars(sam)}))"
        r = self.buscar(self.nc, f, ["userAccountControl"])
        if not r:
            raise RuntimeError(f"no existe la cuenta {sam}")
        uac = int(_uno(r[0], "userAccountControl") or 0)
        nuevo = (uac | 2) if deshabilitar else (uac & ~2)
        if nuevo != uac:
            self.c.modify(r[0]["dn"], {"userAccountControl": [(ldap3.MODIFY_REPLACE, [str(nuevo)])]})
        return r[0]["dn"]
