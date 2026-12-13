"""Vercel WSGI entry point for the WebSecure package."""

from . import create_app


app = create_app()
