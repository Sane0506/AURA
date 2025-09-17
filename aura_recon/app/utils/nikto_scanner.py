
import subprocess
import os
from urllib.parse import urlparse
from app.database import add_nikto_scan

def run_nikto_scan(target):
    """
    Runs a nikto scan on the given target.
    """
    # Handle URLs
    if "://" in target:
        hostname = urlparse(target).hostname
    else:
        hostname = target

    # We need to create a temporary file to store the output of the nikto scan
    # because nikto does not support outputting to stdout in all formats.
    # We will use the CSV format as it is easy to parse.
    output_file = f"nikto_output_{hostname}.csv"

    try:
        # We need to specify the full path to the nikto executable
        # since it is not in the system's PATH.
        # We also need to specify the output file and the format.
        # We will use the -o flag to specify the output file and the -F flag to specify the format.
        subprocess.run(["perl", "C:\\Users\\Asus\\Desktop\\nikto-master\\program\\nikto.pl", "-h", hostname, "-o", output_file, "-F", "csv"], check=True)

        with open(output_file, "r") as f:
            results = f.read()
        
        add_nikto_scan(target, results)
        return results
    except FileNotFoundError:
        return {"error": "Perl not found. Please make sure it is installed and in your PATH."}
    except subprocess.CalledProcessError as e:
        return {"error": f"Nikto scan failed with error: {e}"}
    finally:
        # Clean up the temporary file
        if os.path.exists(output_file):
            os.remove(output_file)
