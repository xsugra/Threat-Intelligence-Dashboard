"""Local web interface. Assumes it is reachable from this machine only."""

from flask import Flask, Response, jsonify, request

from tid.export import CONTENT_TYPES, EXPORTERS
from tid.service import DECISIONS, Service

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")


def create_app(service: Service) -> Flask:
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    # Together these stop other websites from reading or driving the tool: the host list
    # defeats DNS rebinding, and the custom header cannot be sent cross-origin.
    app.config.update(TRUSTED_HOSTS=["127.0.0.1", "localhost"], MAX_CONTENT_LENGTH=2 * 1024 * 1024)

    @app.before_request
    def require_header():
        if request.method == "POST" and request.headers.get("X-TID") != "1":
            return jsonify(error="Missing X-TID header."), 403
        return None

    @app.after_request
    def harden(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") \
            else "no-cache"
        return response

    def body() -> dict:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/state")
    def state():
        return jsonify(service.state())

    @app.post("/api/scan")
    def scan():
        service.scan_now()
        return jsonify(service.state())

    @app.post("/api/endpoints/<ip>/decision")
    def decide(ip: str):
        data = body()
        choice, note = data.get("state"), data.get("note", "")
        if (choice is not None and choice not in DECISIONS) or not isinstance(note, str):
            return jsonify(error="Unknown decision."), 400
        if not service.decide(ip, choice, note):
            return jsonify(error="This address has not been seen on this host."), 404
        return jsonify(service.state())

    @app.post("/api/check")
    def check():
        text = body().get("text")
        if not isinstance(text, str):
            return jsonify(error="Send the text to check."), 400
        return jsonify(service.check(text))

    @app.post("/api/update/<what>")
    def update(what: str):
        if what not in ("feeds", "geo"):
            return jsonify(error="Unknown source."), 404
        if service.demo:
            return jsonify(error="The demo does not download anything."), 409
        service.start_update(what)
        return jsonify(service.state()), 202

    @app.get("/api/export/<kind>")
    def export(kind: str):
        if kind not in EXPORTERS:
            return jsonify(error="Unknown format."), 404
        extension = "stix.json" if kind == "stix" else kind
        return Response(EXPORTERS[kind](service.endpoints()), content_type=CONTENT_TYPES[kind],
                        headers={"Content-Disposition":
                                 f'attachment; filename="connections.{extension}"'})

    return app
