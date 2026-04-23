import ssl
import socket
import datetime

def check_ssl(domain: str):
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET),
            server_hostname=domain
        )
        conn.settimeout(10)
        conn.connect((domain, 443))
        cert = conn.getpeercert()
        conn.close()

        expiry_str = cert["notAfter"]
        expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_date - datetime.datetime.utcnow()).days

        return {
            "valid": True,
            "issued_to": dict(x[0] for x in cert["subject"]).get("commonName", "N/A"),
            "issued_by": dict(x[0] for x in cert["issuer"]).get("organizationName", "N/A"),
            "expiry_date": expiry_date.strftime("%Y-%m-%d"),
            "days_left": days_left,
            "status": "EXPIRING SOON" if days_left < 30 else "VALID"
        }

    except ssl.SSLCertVerificationError:
        return {"valid": False, "status": "INVALID CERTIFICATE", "days_left": 0}
    except Exception as e:
        return {"valid": False, "status": f"ERROR: {str(e)}", "days_left": 0}