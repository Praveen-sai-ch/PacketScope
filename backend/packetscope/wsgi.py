"""WSGI config (kept for completeness; PacketScope runs via ASGI/Daphne)."""
import os
from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "packetscope.settings")
application = get_wsgi_application()
