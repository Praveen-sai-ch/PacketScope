"""
ASGI entrypoint for PacketScope.

Routes standard HTTP requests to Django/DRF and WebSocket connections
to Django Channels consumers, enforcing an explicit origin allowlist.
"""

import os

from channels.routing import ProtocolTypeRouter, URLRouter
from channels.security.websocket import OriginValidator
from django.conf import settings
from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "packetscope.settings")

# Initialize Django ASGI application early so models & apps are ready before routing
django_asgi_app = get_asgi_application()

from packetscope.routing import websocket_urlpatterns  # noqa: E402

application = ProtocolTypeRouter(
    {
        "http": django_asgi_app,
        "websocket": OriginValidator(
            URLRouter(websocket_urlpatterns),
            settings.WS_ALLOWED_ORIGINS,
        ),
    }
)
