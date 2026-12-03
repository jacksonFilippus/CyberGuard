
import os
import base64
from urllib.parse import urlparse
from datetime import datetime, timezone

import requests


FILES_API_URL = "https://www.virustotal.com/api/v3/files/{}"
URLS_API_URL = "https://www.virustotal.com/api/v3/urls/{}"
URL_SUBMIT_API_URL = "https://www.virustotal.com/api/v3/urls"
ANALYSES_API_URL = "https://www.virustotal.com/api/v3/analyses/{}"
VIRUSTOTAL_GUI_URL = "https://www.virustotal.com/gui/url/{}"


def _get_api_key():
    return os.getenv("VIRUSTOTAL_API_KEY")


def _unavailable(message):
    return {
        "status": "unavailable",
        "severity": "unknown",
        "message": message,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "total": 0,
        "engine_detections": [],
        "analysis_date": None,
        "report_url": None,
    }

def _pending_analysis(analysis_id, report_url):
    return {
        "status": "pending",
        "severity": "unknown",
        "message": (
            "The URL has been submitted to VirusTotal. "
            "Its security analysis is still processing. "
            "Please check again shortly."
        ),
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "total": 0,
        "engine_detections": [],
        "analysis_date": None,
        "report_url": report_url,
        "analysis_id": analysis_id,
    }

def _interpret_stats(
    stats,
    resource_name,
    analysis_results=None,
    analysis_date=None,
    report_url=None,
):
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    total = sum(
        value for value in stats.values()
        if isinstance(value, (int, float))
    )

    # Keep the detection status separate from its severity.
    if malicious > 0:
        status = "flagged"

        if malicious == 1:
            severity = "single_engine_warning"
            message = (
                f"One security engine reported this {resource_name} "
                "as malicious. This requires further investigation "
                "and may be a false positive."
            )

        elif malicious <= 4:
            severity = "multiple_engine_warning"
            message = (
                f"{malicious} security engines reported this "
                f"{resource_name} as malicious."
            )

        else:
            severity = "strong_threat_signal"
            message = (
                f"{malicious} security engines reported this "
                f"{resource_name} as malicious."
            )

    elif suspicious > 0:
        status = "suspicious"
        severity = "suspicious"
        message = (
            f"VirusTotal reports {suspicious} suspicious "
            f"detection(s) for this {resource_name}."
        )

    else:
        status = "no_known_detection"
        severity = "no_known_detection"
        message = (
            "No malicious or suspicious detections were reported "
            "in this result. This does not prove it is safe."
        )

    # Extract individual malicious and suspicious engine results.
    engine_detections = []

    if isinstance(analysis_results, dict):
        for engine_name, engine_data in analysis_results.items():
            if not isinstance(engine_data, dict):
                continue

            category = engine_data.get("category")

            if category in ("malicious", "suspicious"):
                engine_detections.append({
                    "engine": str(engine_name)[:100],
                    "category": category,
                    "result": str(
                        engine_data.get("result") or "Detection reported"
                    )[:200],
                })

    # Format the Unix timestamp returned by VirusTotal.
    formatted_date = None

    if isinstance(analysis_date, (int, float)):
        try:
            formatted_date = datetime.fromtimestamp(
                analysis_date,
                tz=timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")
        except (ValueError, OverflowError, OSError):
            formatted_date = None

    return {
        "status": status,
        "severity": severity,
        "message": message,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total": total,
        "engine_detections": engine_detections,
        "analysis_date": formatted_date,
        "report_url": report_url,
    }

def is_reserved_test_domain(url):
    try:
        hostname = (urlparse(url).hostname or "").lower()

        return (
            hostname == "example"
            or hostname.endswith(".example")
            or hostname == "test"
            or hostname.endswith(".test")
            or hostname == "invalid"
            or hostname.endswith(".invalid")
        )

    except ValueError:
        return False

def lookup_file_hash(sha256):
    api_key = _get_api_key()

    if not api_key:
        return _unavailable(
            "VirusTotal API key is not configured."
        )

    try:
        response = requests.get(
            FILES_API_URL.format(sha256),
            headers={"x-apikey": api_key},
            timeout=15,
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "severity": "unknown",
                "message": "No existing report was found for this hash.",
            }

        if response.status_code == 429:
            return _unavailable(
                "The VirusTotal API request limit may have been reached."
            )

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        return _interpret_stats(
            data.get("last_analysis_stats", {}),
            "file",
            analysis_results=data.get("last_analysis_results", {}),
            analysis_date=data.get("last_analysis_date"),
        )

    except requests.RequestException:
        return _unavailable(
            "Could not contact VirusTotal. Please try again later."
        )

    except (KeyError, TypeError, ValueError):
        return _unavailable(
            "The returned file report could not be interpreted."
        )



def lookup_url(url):
    """
    Look up an existing VirusTotal URL report.
    If no report exists, submit the URL for analysis.
    """

    api_key = _get_api_key()

    if not api_key:
        return _unavailable(
            "VirusTotal API key is not configured."
        )
    
    if is_reserved_test_domain(url):
     return _unavailable(
        "This is a reserved testing domain. "
        "Local security checks can still be performed, "
        "but VirusTotal analysis is unavailable."
    )

    headers = {"x-apikey": api_key}

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii").rstrip("=")

    report_url = VIRUSTOTAL_GUI_URL.format(url_id)

    try:
        # STEP 1: Check for an existing report.
        response = requests.get(
            URLS_API_URL.format(url_id),
            headers=headers,
            timeout=15,
        )

        if response.status_code == 429:
            return _unavailable(
                "The VirusTotal API request limit may have been reached."
            )

        if response.status_code == 200:
            data = response.json()["data"]["attributes"]

            return _interpret_stats(
                data.get("last_analysis_stats", {}),
                "URL",
                analysis_results=data.get(
                    "last_analysis_results", {}
                ),
                analysis_date=data.get("last_analysis_date"),
                report_url=report_url,
            )

        if response.status_code != 404:
            response.raise_for_status()

        # STEP 2: No existing report. Submit the URL.
        submit_response = requests.post(
            URL_SUBMIT_API_URL,
            headers=headers,
            data={"url": url},
            timeout=15,
        )

        if submit_response.status_code == 429:
            return _unavailable(
                "VirusTotal's API request limit has been reached."
            )

        submit_response.raise_for_status()

        submission_data = submit_response.json().get(
            "data", {}
        )

        analysis_id = submission_data.get("id")

        if not analysis_id:
            return _unavailable(
                "VirusTotal accepted the request but did not "
                "return an analysis ID."
            )

        # STEP 3: Retrieve the submitted analysis.
        analysis_response = requests.get(
            ANALYSES_API_URL.format(analysis_id),
            headers=headers,
            timeout=15,
        )

        if analysis_response.status_code == 429:
            return _pending_analysis(
                analysis_id,
                report_url,
            )

        analysis_response.raise_for_status()

        analysis_data = analysis_response.json().get(
            "data", {}
        ).get("attributes", {})

        analysis_status = analysis_data.get("status")

        # STEP 4: Check whether scanning has finished.
        if analysis_status != "completed":
            return _pending_analysis(
                analysis_id,
                report_url,
            )

        # STEP 5: Interpret completed results.
        return _interpret_stats(
            analysis_data.get("stats", {}),
            "URL",
            analysis_results=analysis_data.get(
                "results", {}
            ),
            analysis_date=analysis_data.get("date"),
            report_url=report_url,
        )

    except requests.Timeout:
        return _unavailable(
            "The VirusTotal request timed out. Please try again."
        )

    
    except requests.HTTPError as exc:
        response = exc.response
        status_code = response.status_code if response is not None else None

        error_detail = ""

        if response is not None:
            try:
                error_data = response.json()
                error_detail = error_data.get("error", {}).get(
                    "message", ""
                )
            except ValueError:
                error_detail = response.text[:500]

        print(
            f"[VirusTotal] HTTP Error {status_code}: {error_detail}"
        )

        if status_code == 401:
            message = "VirusTotal API key is invalid or unauthorized."
        elif status_code == 403:
            message = "VirusTotal denied API access. Check your API permissions."
        elif status_code == 429:
            message = "VirusTotal API request limit reached."
        else:
            message = (
                f"VirusTotal returned HTTP {status_code}. "
                "Check the application console for details."
            )

        return _unavailable(message)

    except requests.Timeout as exc:
        print(f"[VirusTotal] Timeout: {exc}")
        return _unavailable(
            "The VirusTotal request timed out. Please try again."
        )

    except requests.RequestException as exc:
        print(f"[VirusTotal] Connection error: {exc}")
        return _unavailable(
            "Could not connect to VirusTotal. Please try again later."
        )

    except (KeyError, TypeError, ValueError) as exc:
        print(f"[VirusTotal] Response parsing error: {exc}")
        return _unavailable(
            "The returned VirusTotal data could not be interpreted."
        )


    except (KeyError, TypeError, ValueError):
        return _unavailable(
            "The returned VirusTotal data could not be interpreted."
        )
