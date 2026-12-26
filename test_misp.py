from getpass import getpass
from pymisp import PyMISP, MISPUser

MISP_URL = "http://localhost:8080"

api_key = getpass("Enter your MISP API key: ")

misp = PyMISP(MISP_URL, api_key)

user = misp.get_user("me", pythonify=True)

if not isinstance(user, MISPUser):
    raise RuntimeError("API authentication failed.")

print("Successfully connected to MISP!")
print("Authenticated as:", user.email)
print("MISP version:", misp.misp_instance_version)

