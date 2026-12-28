import requests
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.example.com"}

def safe_fetch_url(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError("blocked host")
    return _http_get(url)

def _http_get(url):
    return requests.get(url).text
