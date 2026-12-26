# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Cartographie statique de la surface d'attaque d'un dépôt (module surface-index, I22).

Usage : python3 -I surface_index.py /src /out/<nom>.sarif

Relève, SANS RIEN EXÉCUTER, ce qu'une application expose : frameworks web,
routes HTTP, points d'entrée (ports exposés, écoutes), formulaires et
descripteurs OpenAPI présents dans le dépôt (CLAUDE.md § 15, I22). La console
en fait des PROPOSITIONS de cibles DAST ; rien n'est jamais déclaré sans un
administrateur (§ 6.5). Bibliothèque standard seulement ; tourne dans le
conteneur jetable du scanner (§ 6.4 : aucun réseau, sources en lecture seule).

Analyse :
  - Python : module ast (décorateurs de routes, path() de Django) ;
  - JavaScript et TypeScript, Java, Go : analyse lexicale, commentaires
    retirés ; une route n'est relevée que dans un fichier qui importe un
    framework serveur connu (un client HTTP n'est pas une route) ;
  - Next.js : routes déduites du chemin des fichiers (pages/api, app/**/route) ;
  - gabarits HTML : balises <form>, méthode, action et NOMS des champs ;
  - OpenAPI / Swagger (JSON, YAML lu ligne à ligne) : chemins et méthodes.

Le dépôt analysé est hostile : aucun lien symbolique n'est suivi, les
fichiers trop gros et les répertoires de dépendances sont ignorés, toutes les
tailles sont bornées. Aucun extrait de code n'est copié dans la sortie :
seulement des métadonnées (méthode, chemin, port, nom de champ, fichier, ligne).

Sortie : SARIF 2.1.0 dont chaque résultat est « informational » (ce n'est pas
un problème ; la console ne l'ingère pas comme résultat d'analyse) :
  ruleId surface-index/route | entrypoint | form | openapi, emplacement
  (fichier, ligne), properties propres à chaque type ;
  runs[0].properties["scanoria/surface"] = { version, languages, frameworks,
  files, truncated, errors, skipped }.

Garde d'authentification (1.1.0, chemin critique P2) : une route porte
properties.auth = "seen" quand une garde est visible à côté d'elle (décorateur
login_required, Depends(get_current_user), middleware requireAuth, @UseGuards,
@PreAuthorize…), "not-seen" quand le langage est lu et qu'aucune n'est visible
DANS LE FICHIER ; pas de propriété quand on ne sait pas (Go, Django, Next.js).
« not-seen » n'affirme pas que la route est ouverte : une garde globale déclarée
ailleurs n'est pas suivie.

Fichiers publics (1.2.0, « applications en ligne » T9) : les fichiers d'un
dossier public (public/, static/, wwwroot/…) sont relevés avec leur empreinte Git,
dans runs[0].properties["scanoria/public"] = { files: [[chemin, empreinte]],
truncated }. La console les compare à ceux que l'application en ligne sert.
"""

import ast
import hashlib
import json
import os
import re
import stat
import sys
from urllib.parse import quote

VERSION = "1.2.0"
SURFACE_VERSION = 1
MAX_FILES = 20000
MAX_FILE_BYTES = 1 << 20
MAX_RESULTS = 5000
MAX_PER_FILE = 500
MAX_DEPTH = 40
MAX_PATH = 300
MAX_FIELDS = 30
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
             ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache", "dist", "build", "target",
             ".gradle", ".idea", ".next", ".nuxt", "coverage"}
VENDORED_DIRS = {"vendor", "third_party"}
LANG_BY_EXT = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go",
    ".java": "java",
}
# Dossiers dont le contenu est servi tel quel ; pages HTML écartées, trop souvent réécrites en route.
PUBLIC_DIRS = {"public", "static", "wwwroot", "htdocs", "www", "public_html", "webroot", "web"}
PUBLIC_EXTS = {".css", ".js", ".mjs", ".txt", ".json", ".xml", ".svg", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".webp",
               ".woff", ".woff2", ".ttf", ".webmanifest"}
NOT_SERVED = {"test", "tests", "spec", "fixtures", "testbed", "examples", "docs", "node_modules", ".git"}
PUBLIC_NAME_RE = re.compile(r"[A-Za-z0-9._~@+/-]{1,280}\Z")
MAX_PUBLIC = 300
MAX_PUBLIC_SEEN = 100000
TEMPLATE_EXTS = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".vue", ".jsx", ".tsx", ".ejs", ".hbs", ".twig", ".erb"}
METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
FIELD_RE = re.compile(r"[A-Za-z0-9_.\[\]-]{1,100}\Z")

# Frameworks serveur reconnus : préfixe du module importé → nom affiché.
PY_FRAMEWORKS = {"flask": "flask", "fastapi": "fastapi", "django": "django", "aiohttp": "aiohttp",
                 "tornado": "tornado", "starlette": "starlette", "bottle": "bottle", "sanic": "sanic"}
JS_FRAMEWORKS = {"express": "express", "fastify": "fastify", "koa": "koa", "@koa/router": "koa", "koa-router": "koa",
                 "@nestjs/common": "nestjs", "@hapi/hapi": "hapi", "hono": "hono", "next": "nextjs", "restify": "restify"}
JAVA_FRAMEWORKS = {"org.springframework.web": "spring", "javax.ws.rs": "jax-rs", "jakarta.ws.rs": "jax-rs",
                   "io.micronaut.http": "micronaut", "io.javalin": "javalin"}
GO_FRAMEWORKS = {"net/http": "net/http", "github.com/gin-gonic/gin": "gin", "github.com/labstack/echo": "echo",
                 "github.com/go-chi/chi": "chi", "github.com/gofiber/fiber": "fiber", "github.com/gorilla/mux": "gorilla"}


# Noms de gardes d'authentification ou d'autorisation (décorateurs, dépendances, middlewares).
# Comparaison par MOTS entiers du nom (camelCase, _, -, .) : « author » ou « authors »
# ne sont pas « auth ».
AUTH_WORDS = {"auth", "authn", "authz", "authenticate", "authenticated", "authentication", "authorize", "authorized",
              "authorization", "login", "logged", "jwt", "guard", "guards", "secured", "permission", "permissions",
              "passport", "oauth", "oauth2", "preauthorize", "rolesallowed"}
AUTH_PHRASES = ("current_user", "verify_token", "require_user", "roles_required", "role_required", "admin_required")
NAME_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+")
JS_STRING_RE = re.compile(r"""'(?:[^'\\\n]|\\.){0,400}'|"(?:[^"\\\n]|\\.){0,400}"|`(?:[^`\\]|\\.){0,400}`""")


PAREN_RE = re.compile(r"\([^()]*\)")


def same_member(code, a, b):
    """Vrai si deux annotations (positions a et b) décorent le même membre : rien que des
    annotations entre elles, aucun « { », « } » ni « ; » hors des parenthèses."""
    seg = code[min(a, b):max(a, b)]
    if len(seg) > 2000:
        return False
    for _ in range(5):
        seg, n = PAREN_RE.subn("", seg)
        if not n:
            break
    return not any(c in seg for c in "{};")


def annotated_guard(code, pos, guards, classes):
    """Garde (annotation ou décorateur) du membre en pos, ou de SA classe : la dernière
    déclaration de classe avant pos, la garde n'étant séparée d'elle que par des annotations."""
    if any(same_member(code, g, pos) for g in guards):
        return True
    owner = max((c for c in classes if c < pos), default=None)
    return owner is not None and any(g < owner and same_member(code, g, owner) for g in guards)


def auth_name(name):
    if not name:
        return False
    words = [w.lower() for w in NAME_WORD_RE.findall(name[:200])]
    if any(w in AUTH_WORDS for w in words):
        return True
    joined = "_".join(words)
    return any(p in joined for p in AUTH_PHRASES)


def clean(text, limit):
    return CTRL_RE.sub(" ", str(text)).strip()[:limit]


def clean_path(p):
    """Chemin de route borné, commençant par « / » ; None s'il est vide ou douteux."""
    p = clean(p, MAX_PATH)
    if not p or " " in p:
        return None
    if not p.startswith("/"):
        p = "/" + p
    return p


def join_paths(prefix, path):
    if not prefix:
        return clean_path(path)
    a = (clean_path(prefix) or "").rstrip("/")
    b = clean_path(path or "/") or "/"
    return clean_path(a + ("" if b == "/" else b)) or clean_path(a or "/")


class Surface:
    def __init__(self):
        self.results = []
        self.seen = set()
        self.languages = set()
        self.frameworks = {}  # (nom, langage) → nombre de fichiers
        self.files = 0
        self.errors = 0
        self.skipped = 0
        self.truncated = False

    def framework(self, name, language):
        key = (name, language)
        self.frameworks[key] = self.frameworks.get(key, 0) + 1

    def add(self, kind, path, line, props, message):
        key = (kind, path, json.dumps(props, sort_keys=True))
        if key in self.seen:
            return True
        if len(self.results) >= MAX_RESULTS:
            self.truncated = True
            return False
        self.seen.add(key)
        self.results.append({
            "ruleId": "surface-index/" + kind,
            "kind": "informational",
            "level": "none",
            "message": {"text": clean(message, 400)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(path, safe="/._-~+@")},
                "region": {"startLine": max(1, int(line))},
            }}],
            "properties": props,
        })
        return True


class FileEmitter:
    """Émetteur d'un fichier : borne le nombre d'entrées par fichier."""

    def __init__(self, surface, rel, language):
        self.s = surface
        self.rel = rel
        self.language = language
        self.count = 0

    def _emit(self, kind, line, props, message):
        self.count += 1
        if self.count > MAX_PER_FILE:
            self.s.truncated = True
            return False
        return self.s.add(kind, self.rel, line, props, message)

    def route(self, line, method, path, framework, auth=None):
        path = clean_path(path)
        if not path:
            return True
        method = method.upper() if method and method.upper() in METHODS else "ANY"
        props = {"language": self.language, "framework": framework, "method": method, "path": path}
        if auth is not None:
            props["auth"] = "seen" if auth else "not-seen"
        return self._emit("route", line, props, "%s %s" % (method, path))

    def entrypoint(self, line, kind, port, framework=None):
        if port is not None and not (0 < port < 65536):
            return True
        props = {"kind": kind, "port": port, "language": self.language}
        if framework:
            props["framework"] = framework
        return self._emit("entrypoint", line, props, "%s %s" % (kind, port if port is not None else "-"))

    def form(self, line, method, action, fields):
        method = method.upper() if method and method.upper() in METHODS else "GET"
        action = clean_path(action) if action and not re.match(r"[a-z][a-z0-9+.-]*:", action, re.I) else None
        names = []
        for f in fields:
            if FIELD_RE.match(f) and f not in names:
                names.append(f)
            if len(names) >= MAX_FIELDS:
                break
        return self._emit("form", line, {"method": method, "action": action, "fields": names},
                          "form %s %s" % (method, action or "(même page)"))

    def openapi(self, line, method, path, operation_id=None):
        path = clean_path(path)
        if not path:
            return True
        method = method.upper() if method and method.upper() in METHODS else "ANY"
        props = {"method": method, "path": path}
        if operation_id and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", operation_id):
            props["operation_id"] = operation_id
        return self._emit("openapi", line, props, "openapi %s %s" % (method, path))


def line_at(text, pos):
    return text.count("\n", 0, pos) + 1


# --------------------------------------------------------------------------
# Python (ast)
# --------------------------------------------------------------------------

PY_ROUTE_ATTRS = {"route": None, "api_route": None, "get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE",
                  "patch": "PATCH", "head": "HEAD", "options": "OPTIONS", "websocket": "GET"}
AIOHTTP_ADD = {"add_get": "GET", "add_post": "POST", "add_put": "PUT", "add_delete": "DELETE", "add_patch": "PATCH"}


def str_const(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def py_frameworks(tree):
    found = set()
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module]
        for n in names:
            fw = PY_FRAMEWORKS.get(n.split(".")[0])
            if fw:
                found.add(fw)
    return found


def py_methods(call):
    for kw in call.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            return [m.upper() for m in (str_const(e) for e in kw.value.elts) if m]
    return []


def py_port(call):
    for kw in call.keywords:
        if kw.arg == "port" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
            return kw.value.value
    return None


def py_names(node):
    """Noms (Name, Attribute, appel) apparaissant dans une expression."""
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            out.append(n.attr)
    return out


def py_dep_calls(node):
    """Arguments des Depends(…) / Security(…) d'une expression."""
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            fname = n.func.id if isinstance(n.func, ast.Name) else n.func.attr if isinstance(n.func, ast.Attribute) else ""
            if fname in ("Depends", "Security"):
                yield from n.args


def py_auth(node, route_dec):
    """Garde visible sur la fonction : autre décorateur, dependencies=[…] du décorateur, Depends() des paramètres."""
    for dec in node.decorator_list:
        if dec is route_dec:
            for kw in getattr(dec, "keywords", []):
                if kw.arg == "dependencies" and any(auth_name(x) for a in py_dep_calls(kw.value) for x in py_names(a)):
                    return True
            continue
        target = dec.func if isinstance(dec, ast.Call) else dec
        if any(auth_name(x) for x in py_names(target)):
            return True
    args = getattr(node, "args", None)
    if args is not None:
        for d in list(args.defaults) + [k for k in args.kw_defaults if k is not None]:
            if any(auth_name(x) for a in py_dep_calls(d) for x in py_names(a)):
                return True
        for a in list(args.args) + list(args.kwonlyargs):
            ann = a.annotation
            if ann is not None and any(auth_name(x) for d in py_dep_calls(ann) for x in py_names(d)):
                return True
    return False


def index_python(text, em, surface):
    tree = ast.parse(text)
    fws = py_frameworks(tree)
    for fw in sorted(fws):
        surface.framework(fw, "python")
    if not fws:
        return
    main_fw = sorted(fws)[0]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute) or not dec.args:
                    continue
                attr = dec.func.attr
                path = str_const(dec.args[0])
                if attr not in PY_ROUTE_ATTRS or path is None or not path.startswith("/"):
                    continue
                methods = py_methods(dec) or [PY_ROUTE_ATTRS[attr] or ("GET" if "flask" in fws or "bottle" in fws else "ANY")]
                guarded = py_auth(node, dec)
                for m in methods:
                    if not em.route(dec.lineno, m, path, main_fw, guarded):
                        return
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
            if name in ("path", "re_path", "url") and "django" in fws and node.args:
                route = str_const(node.args[0])
                if route is not None:
                    route = route.lstrip("^").rstrip("$")
                    if not em.route(node.lineno, "ANY", route or "/", "django"):
                        return
            elif name in AIOHTTP_ADD and node.args:
                route = str_const(node.args[0])
                if route and route.startswith("/") and not em.route(node.lineno, AIOHTTP_ADD[name], route, main_fw):
                    return
            elif name == "add_route" and len(node.args) >= 2:
                method, route = str_const(node.args[0]), str_const(node.args[1])
                if method and route and route.startswith("/") and not em.route(node.lineno, method, route, main_fw):
                    return
            elif name == "run" and py_port(node) is not None:
                em.entrypoint(node.lineno, "listen", py_port(node), main_fw)


# --------------------------------------------------------------------------
# JavaScript / TypeScript, Java, Go (analyse lexicale)
# --------------------------------------------------------------------------

def strip_c_comments(text):
    """Retire // et /* */ hors des chaînes, en gardant les retours à la ligne (lignes exactes)."""
    out = []
    i, n = 0, len(text)
    quote_ch = None
    while i < n:
        c = text[i]
        if quote_ch:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote_ch:
                quote_ch = None
            i += 1
            continue
        if c in "\"'`":
            quote_ch = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            chunk = text[i:n if j < 0 else j + 2]
            out.append("\n" * chunk.count("\n"))
            i = n if j < 0 else j + 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


JS_IMPORT_RE = re.compile(r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)(['"])([^'"\n]{1,200})\1""")
JS_ROUTE_RE = re.compile(r"""\b([A-Za-z_$][\w$]{0,60})\s*\.\s*(get|post|put|delete|del|patch|all|head|options)\s*\(\s*(['"`])(/[^'"`\n]{0,300})\3""")
JS_CLIENTS = {"axios", "http", "https", "request", "superagent", "client", "$http", "ky", "got", "fetch", "cy", "page",
              "wrapper", "supertest", "agent", "api", "map", "params", "searchParams", "headers", "cache", "store", "localStorage",
              "sessionStorage", "config", "process", "env", "Reflect", "window", "document"}
NEST_CONTROLLER_RE = re.compile(r"""@Controller\s*\(\s*(?:(['"`])([^'"`\n]{0,300})\1)?""")
NEST_ROUTE_RE = re.compile(r"""@(Get|Post|Put|Delete|Patch|All|Head|Options)[ \t]{0,10}\([ \t]{0,10}(?:(['"`])([^'"`\n]{0,300})\2[ \t]{0,10})?\)""")
JS_LISTEN_RE = re.compile(r"""\.\s*listen\s*\(\s*(?:\{\s*port\s*:\s*)?(?:[\w$.]+\s*(?:\|\||\?\?)\s*)?(\d{2,5})\b""")


def js_frameworks(text):
    fws = set()
    for m in JS_IMPORT_RE.finditer(text):
        mod = m.group(2)
        fw = JS_FRAMEWORKS.get(mod) or JS_FRAMEWORKS.get(mod.split("/")[0])
        if fw:
            fws.add(fw)
    return fws


def nextjs_route(rel):
    """Route Next.js déduite du chemin (pages/api/**, app/**/route.*) ; None sinon."""
    parts = rel.split("/")
    for anchor in ("pages", "app"):
        if anchor in parts:
            sub = parts[parts.index(anchor) + 1:]
            base, _ = os.path.splitext(sub[-1]) if sub else ("", "")
            if anchor == "pages" and sub[:1] == ["api"]:
                segs = sub[:-1] + ([] if base == "index" else [base])
                return "/" + "/".join(segs)
            if anchor == "app" and base == "route":
                segs = [s for s in sub[:-1] if not (s.startswith("(") and s.endswith(")"))]
                return "/" + "/".join(segs)
    return None


JS_USE_RE = re.compile(r"\.\s*use\s*\(")
NEST_GUARD_RE = re.compile(r"@UseGuards\s*\(")
JS_ARGS_WINDOW = 400


def js_route_guarded(code, end):
    """Garde parmi les arguments qui suivent le chemin d'une route : tous sauf le dernier,
    qui est le gestionnaire (nommé ou fonction en ligne). Chaînes retirées : « '/auth' » ou
    « 'jwt' » ne sont pas des gardes."""
    text = JS_STRING_RE.sub('""', code[end:end + JS_ARGS_WINDOW])
    args, cur, depth = [], [], 0
    for c in text:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    args.append("".join(cur))
    args = [a.strip() for a in args if a.strip()]
    # Une garde est un nom (requireAuth) ou un appel (passport.authenticate(…)).
    return any(auth_name(re.match(r"[A-Za-z_$][\w$.]*", a).group(0)) for a in args[:-1]
               if re.match(r"[A-Za-z_$]", a))


def js_file_guard(code):
    """Middleware de garde posé par « x.use(requireAuth) » dans le fichier."""
    for m in JS_USE_RE.finditer(code):
        inner = code[m.end():m.end() + 200].split(")")[0]
        # « app.use('/auth', authRouter) » monte un routeur sous un préfixe : ce n'est pas une garde.
        if re.match(r"""\s*['"`]""", inner):
            continue
        if any(auth_name(a) for a in re.findall(r"[A-Za-z_$][\w$.]*", JS_STRING_RE.sub('""', inner))):
            return m.start()
    return None


def index_js(text, em, surface, rel):
    code = strip_c_comments(text)
    fws = js_frameworks(code)
    for fw in sorted(fws):
        surface.framework(fw, em.language)
    if "nextjs" in fws or re.search(r"(?:^|/)(?:(?:pages/api/)|(?:app/(?:[^/]+/)*route\.(?:js|ts|mjs)$))", rel):
        route = nextjs_route(rel)
        if route:
            exported = re.findall(r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b", code)
            for m in (exported or ["ANY"]):
                if not em.route(1, m, route, "nextjs"):
                    return
    server_fws = fws - {"nextjs"}
    if not server_fws:
        return
    main_fw = sorted(server_fws)[0]
    if "nestjs" in server_fws:
        ctrl = NEST_CONTROLLER_RE.search(code)
        prefix = ctrl.group(2) if ctrl and ctrl.group(2) else ""
        guards = [g.start() for g in NEST_GUARD_RE.finditer(code)]
        classes = [c.start() for c in CLASS_RE.finditer(code)]
        for m in NEST_ROUTE_RE.finditer(code):
            guarded = annotated_guard(code, m.start(), guards, classes)
            if not em.route(line_at(code, m.start()), m.group(1), join_paths(prefix, m.group(3) or "/"), "nestjs", guarded):
                return
    file_guard = js_file_guard(code)
    for m in JS_ROUTE_RE.finditer(code):
        if m.group(1) in JS_CLIENTS:
            continue
        method = "DELETE" if m.group(2) == "del" else ("ANY" if m.group(2) == "all" else m.group(2))
        guarded = (file_guard is not None and file_guard < m.start()) or js_route_guarded(code, m.end())
        if not em.route(line_at(code, m.start()), method, m.group(4), main_fw, guarded):
            return
    for m in JS_LISTEN_RE.finditer(code):
        em.entrypoint(line_at(code, m.start()), "listen", int(m.group(1)), main_fw)


JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)", re.M)
SPRING_MAP_RE = re.compile(r"""@(Get|Post|Put|Delete|Patch|Request)Mapping\b\s*(\(([^)]{0,600})\))?""")
JAXRS_PATH_RE = re.compile(r"""@Path\s*\(\s*"([^"\n]{0,300})"\s*\)""")
JAXRS_METHOD_RE = re.compile(r"""@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b""")
CLASS_RE = re.compile(r"\b(?:class|interface|record)\s+\w+")
JAVA_STR_RE = re.compile(r'"([^"\n]{0,300})"')
JAVA_GUARD_RE = re.compile(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|Authenticated)\b")
REQUEST_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)")


def spring_path(args):
    if not args:
        return "/"
    m = re.search(r"""\b(?:value|path)[ \t]{0,10}=[ \t]{0,10}(?:\{[ \t]{0,10})?"([^"\n]{0,300})\"""", args)
    if m:
        return m.group(1)
    m = re.match(r"""[ \t]{0,10}(?:\{[ \t]{0,10})?"([^"\n]{0,300})\"""", args)
    return m.group(1) if m else "/"


def index_java(text, em, surface):
    code = strip_c_comments(text)
    fws = set()
    for m in JAVA_IMPORT_RE.finditer(code):
        for prefix, fw in JAVA_FRAMEWORKS.items():
            if m.group(1).startswith(prefix):
                fws.add(fw)
    for fw in sorted(fws):
        surface.framework(fw, "java")
    if not fws:
        return
    cls = CLASS_RE.search(code)
    head = cls.start() if cls else 0
    prefix = ""
    guards = [g.start() for g in JAVA_GUARD_RE.finditer(code)]
    classes = [c.start() for c in CLASS_RE.finditer(code)]

    def java_guarded(pos):
        return annotated_guard(code, pos, guards, classes)
    if "spring" in fws:
        for m in SPRING_MAP_RE.finditer(code):
            if m.group(1) == "Request" and m.start() < head:
                prefix = spring_path(m.group(3))
                break
        for m in SPRING_MAP_RE.finditer(code):
            if m.start() < head:
                continue
            args = m.group(3)
            if m.group(1) == "Request":
                methods = REQUEST_METHOD_RE.findall(args or "") or ["ANY"]
            else:
                methods = [m.group(1).upper()]
            for meth in methods:
                if not em.route(line_at(code, m.start()), meth, join_paths(prefix, spring_path(args)), "spring",
                                java_guarded(m.start())):
                    return
    if "jax-rs" in fws:
        paths = list(JAXRS_PATH_RE.finditer(code))
        cprefix = next((p.group(1) for p in paths if p.start() < head), "")
        for meth in JAXRS_METHOD_RE.finditer(code):
            if meth.start() < head:
                continue
            # @Path de la méthode : le plus proche dans les 400 caractères qui suivent ou précèdent.
            near = [p for p in paths if p.start() >= head and abs(p.start() - meth.start()) < 400]
            sub = min(near, key=lambda p: abs(p.start() - meth.start())).group(1) if near else "/"
            if not em.route(line_at(code, meth.start()), meth.group(1), join_paths(cprefix, sub), "jax-rs",
                            java_guarded(meth.start())):
                return


GO_IMPORT_RE = re.compile(r'"([\w./-]{1,200})"')
GO_ROUTE_RE = re.compile(r"""\b([A-Za-z_]\w{0,60})\s*\.\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Handle|HandleFunc|Get|Post|Put|Delete|Patch|Head|Options)\s*\(\s*"([^"\n]{1,300})\"""")
GO_LISTEN_RE = re.compile(r"""\b(?:ListenAndServe(?:TLS)?|Run|Start|Listen)\s*\(\s*"[\w.\[\]-]*:(\d{2,5})\"""")


def go_imports(code):
    m = re.search(r"\bimport\s*\((.*?)\)", code, re.S)
    block = m.group(1) if m else ""
    single = re.findall(r'\bimport\s+(?:\w+\s+)?"([^"\n]{1,200})"', code)
    return set(GO_IMPORT_RE.findall(block)) | set(single)


def index_go(text, em, surface):
    code = strip_c_comments(text)
    fws = set()
    for imp in go_imports(code):
        for prefix, fw in GO_FRAMEWORKS.items():
            if imp == prefix or imp.startswith(prefix + "/"):
                fws.add(fw)
    for fw in sorted(fws):
        surface.framework(fw, "go")
    if not fws:
        return
    main_fw = sorted(fws - {"net/http"})[0] if fws - {"net/http"} else "net/http"
    for m in GO_ROUTE_RE.finditer(code):
        verb, pattern = m.group(2), m.group(3)
        method = verb.upper() if verb.upper() in METHODS else "ANY"
        if verb in ("Handle", "HandleFunc"):
            # Go 1.22 : « GET /chemin » dans le motif.
            sp = pattern.split(" ", 1)
            if len(sp) == 2 and sp[0] in METHODS:
                method, pattern = sp[0], sp[1].strip()
        if not pattern.startswith("/"):
            continue
        if not em.route(line_at(code, m.start()), method, pattern, "net/http" if m.group(1) == "http" else main_fw):
            return
    for m in GO_LISTEN_RE.finditer(code):
        em.entrypoint(line_at(code, m.start()), "listen", int(m.group(1)), main_fw)


# --------------------------------------------------------------------------
# Dockerfile, configuration, gabarits, OpenAPI
# --------------------------------------------------------------------------

EXPOSE_RE = re.compile(r"^[ \t]*EXPOSE[ \t]+(\S[^\n]*)$", re.M | re.I)
SPRING_PORT_RE = re.compile(r"^\s*server\.port\s*[=:]\s*(\d{2,5})\s*$", re.M)
YAML_PORT_LINE_RE = re.compile(r"^[ \t]+port:[ \t]*(\d{2,5})[ \t]*$")


def index_dockerfile(text, em):
    for m in EXPOSE_RE.finditer(text):
        for tok in m.group(1).split()[:20]:
            p = tok.split("/")[0]
            if p.isdigit():
                em.entrypoint(line_at(text, m.start()), "expose", int(p))


def yaml_server_ports(text):
    """Ports « server: / port: » d'un application.yml, lus ligne à ligne (aucun retour arrière)."""
    in_server = False
    for no, line in enumerate(text.split("\n"), 1):
        if line.rstrip() == "server:":
            in_server = True
            continue
        if in_server and line and not line[0].isspace():
            in_server = False
        if in_server:
            m = YAML_PORT_LINE_RE.match(line)
            if m:
                yield no, int(m.group(1))


def index_spring_config(text, em):
    for m in SPRING_PORT_RE.finditer(text):
        em.entrypoint(line_at(text, m.start(1)), "config", int(m.group(1)), "spring")
    for no, port in yaml_server_ports(text):
        em.entrypoint(no, "config", port, "spring")


FORM_RE = re.compile(r"<form\b([^>]{0,2000})>", re.I)
ATTR_RE = re.compile(r"""\b([:@]?[\w-]{1,40})\s*=\s*(?:"([^"]{0,500})"|'([^']{0,500})')""")
FIELD_TAG_RE = re.compile(r"""<(?:input|select|textarea|button)\b[^>]{0,2000}?\bname\s*=\s*["']([^"'\n]{1,100})["']""", re.I)


def index_template(text, em):
    for m in FORM_RE.finditer(text):
        attrs = {a.group(1).lower(): (a.group(2) if a.group(2) is not None else a.group(3)) for a in ATTR_RE.finditer(m.group(1))}
        end = text.lower().find("</form", m.end(), m.end() + 20000)
        body = text[m.end():end if end > 0 else m.end() + 20000]
        fields = FIELD_TAG_RE.findall(body)
        action = attrs.get("action")
        if action and ("{{" in action or "{%" in action or "<%" in action or "${" in action):
            action = None
        if not em.form(line_at(text, m.start()), attrs.get("method", "GET"), action, fields):
            return


OPENAPI_NAME_RE = re.compile(r"(?:openapi|swagger)[\w.-]{0,60}\.(?:json|ya?ml)\Z", re.I)
YAML_PATH_RE = re.compile(r"""^([ ]{1,8})(['"]?)(/[^'":\n]{0,300})\2\s*:\s*$""")
YAML_METHOD_RE = re.compile(r"^([ ]{2,16})(get|post|put|delete|patch|head|options)\s*:\s*$")


def index_openapi(text, em, rel):
    if rel.endswith(".json"):
        doc = json.loads(text)
        if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc) or not isinstance(doc.get("paths"), dict):
            return
        for path, ops in list(doc["paths"].items())[:2000]:
            if not isinstance(path, str) or not isinstance(ops, dict):
                continue
            for meth, op in ops.items():
                if isinstance(meth, str) and meth.upper() in METHODS:
                    op_id = op.get("operationId") if isinstance(op, dict) and isinstance(op.get("operationId"), str) else None
                    if not em.openapi(1, meth, path, op_id):
                        return
        return
    lines = text.split("\n")
    if not any(re.match(r"^(openapi|swagger)\s*:", ln) for ln in lines[:50]):
        return
    in_paths = False
    path, path_indent = None, 0
    for i, ln in enumerate(lines, 1):
        if re.match(r"^paths\s*:\s*$", ln):
            in_paths = True
            continue
        if in_paths and re.match(r"^\S", ln):
            in_paths = False
        if not in_paths:
            continue
        mp = YAML_PATH_RE.match(ln)
        if mp:
            path, path_indent = mp.group(3), len(mp.group(1))
            continue
        mm = YAML_METHOD_RE.match(ln)
        if mm and path and len(mm.group(1)) > path_indent and not em.openapi(i, mm.group(2), path):
            return


# --------------------------------------------------------------------------
# Parcours
# --------------------------------------------------------------------------

def read_bytes(path):
    """Octets d'un fichier ordinaire (jamais un lien), ou None."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        data = os.read(fd, MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES:
        return None
    return data


def read_regular(path):
    """Texte d'un fichier ordinaire (jamais un lien), ou None."""
    data = read_bytes(path)
    return None if data is None else data.decode("utf-8", errors="replace")


def public_files(root):
    """Fichiers des dossiers publics avec leur empreinte Git, les plus proches de la racine d'abord ; (liste, tronquée)."""
    root = os.path.abspath(root)
    found, seen = [], 0
    for base, dirs, files in os.walk(root, followlinks=False):
        rel = os.path.relpath(base, root)
        parts = [] if rel == "." else rel.split(os.sep)
        served = any(p in PUBLIC_DIRS for p in parts)
        # Hors d'un dossier public, les dossiers générés sont ignorés ; dedans, ils sont servis.
        dirs[:] = [d for d in sorted(dirs) if d.lower() not in NOT_SERVED and (served or d not in SKIP_DIRS)
                   and len(parts) < MAX_DEPTH and not os.path.islink(os.path.join(base, d))]
        seen += len(files)
        for f in files if served else []:
            path = "/".join(parts + [f])
            if os.path.splitext(f)[1].lower() in PUBLIC_EXTS and not f.startswith(".") and PUBLIC_NAME_RE.match(path):
                found.append((len(parts), path))
        if seen > MAX_PUBLIC_SEEN:
            break
    out = []
    found.sort()
    for _, path in found[:MAX_PUBLIC]:
        data = read_bytes(os.path.join(root, *path.split("/")))
        # Un pointeur Git LFS n'est pas le fichier servi.
        if data and not data.startswith(b"version https://git-lfs"):
            out.append([path, hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()])
    return out, len(found) > MAX_PUBLIC or seen > MAX_PUBLIC_SEEN


def classify(name, rel):
    """Analyseurs d'un fichier : liste de (type, langage)."""
    low = name.lower()
    ext = os.path.splitext(low)[1]
    kinds = []
    if LANG_BY_EXT.get(ext):
        kinds.append(("code", LANG_BY_EXT[ext]))
    if ext in TEMPLATE_EXTS:
        kinds.append(("template", None))
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile") or low == "containerfile":
        kinds.append(("dockerfile", None))
    if re.fullmatch(r"application(-[\w-]{1,40})?\.(properties|ya?ml)", low):
        kinds.append(("spring-config", "java"))
    if OPENAPI_NAME_RE.fullmatch(low):
        kinds.append(("openapi", None))
    return kinds


def walk(root, surface):
    root = os.path.abspath(root)
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        keep = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                if d in VENDORED_DIRS:
                    surface.skipped += 1
                continue
            if os.path.islink(os.path.join(base, d)) or depth >= MAX_DEPTH:
                surface.skipped += 1
                continue
            keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            rel = (f if rel_base == "." else os.path.join(rel_base, f)).replace(os.sep, "/")
            kinds = classify(f, rel)
            if not kinds:
                continue
            full = os.path.join(base, f)
            if os.path.islink(full):
                surface.skipped += 1
                continue
            yield rel, full, kinds


def build(root):
    surface = Surface()
    for rel, full, kinds in walk(root, surface):
        if surface.files >= MAX_FILES:
            surface.truncated = True
            break
        text = read_regular(full)
        if text is None:
            surface.skipped += 1
            continue
        surface.files += 1
        for kind, lang in kinds:
            em = FileEmitter(surface, rel, lang)
            try:
                if kind == "code":
                    surface.languages.add(lang)
                    if lang == "python":
                        index_python(text, em, surface)
                    elif lang in ("javascript", "typescript"):
                        index_js(text, em, surface, rel)
                    elif lang == "java":
                        index_java(text, em, surface)
                    elif lang == "go":
                        index_go(text, em, surface)
                elif kind == "template":
                    index_template(text, em)
                elif kind == "dockerfile":
                    index_dockerfile(text, em)
                elif kind == "spring-config":
                    index_spring_config(text, em)
                elif kind == "openapi":
                    index_openapi(text, em, rel)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                surface.errors += 1
        if surface.truncated and len(surface.results) >= MAX_RESULTS:
            break
    return surface


RULES = [
    ("route", "HTTP route declared by the code"),
    ("entrypoint", "Network entry point (exposed or listened port)"),
    ("form", "HTML form and its field names"),
    ("openapi", "Operation of an OpenAPI descriptor"),
]


def sarif(surface, public=((), False)):
    frameworks = [{"name": n, "language": lang, "files": c} for (n, lang), c in sorted(surface.frameworks.items())]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "surface-index",
                "version": VERSION,
                "rules": [{"id": "surface-index/" + r, "shortDescription": {"text": t}, "defaultConfiguration": {"level": "none"}}
                          for r, t in RULES],
            }},
            "properties": {"scanoria/surface": {
                "version": SURFACE_VERSION, "languages": sorted(surface.languages), "frameworks": frameworks,
                "files": surface.files, "truncated": surface.truncated, "errors": surface.errors, "skipped": surface.skipped,
            }, "scanoria/public": {"files": [list(f) for f in public[0]], "truncated": public[1]}},
            "results": surface.results,
        }],
    }


def run(src, out):
    """Cartographie de src écrite dans out (écriture atomique) ; 0 si réussi, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("surface-index: sources introuvables", file=sys.stderr)
        return 2
    sys.setrecursionlimit(4000)
    surface = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(surface, public_files(src)), fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, out)
    print("surface-index: %d fichiers, %d entrées, frameworks %s%s" % (
        surface.files, len(surface.results), ",".join(sorted({n for n, _ in surface.frameworks})) or "-",
        ", tronqué" if surface.truncated else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: surface_index.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
