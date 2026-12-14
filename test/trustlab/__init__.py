from flask import Flask
from .auth import load_principal
from .routes import api

def create_app():
    app = Flask(__name__)
    app.before_request(load_principal)
    app.register_blueprint(api)
    return app
