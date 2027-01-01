"""WebSocket URL routes for PacketScope."""
from django.urls import path
from analyzer import consumers

websocket_urlpatterns = [
    path("ws/capture/", consumers.CaptureConsumer.as_asgi()),
]
