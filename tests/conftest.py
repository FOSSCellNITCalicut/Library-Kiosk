"""
Shared pytest configuration and fixtures for the Secure RFID Library Kiosk test suite.
"""

from hypothesis import settings

settings.register_profile("ci", max_examples=100)
settings.load_profile("ci")
