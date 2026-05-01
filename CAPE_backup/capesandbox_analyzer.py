#!/usr/bin/env python3
# encoding: utf-8

from cortexutils.analyzer import Analyzer
import requests
import time
from os.path import basename


class CAPESandboxAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.url = self.get_param("config.url", None, "CAPESandbox url is missing")
        self.url = self.url + "/" if not self.url.endswith("/") else self.url
        self.token = self.get_param("config.token", None, None)
        self.verify_ssl = self.get_param("config.verifyssl", True, None)
        if not self.verify_ssl:
            from requests.packages.urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

    def summary(self, raw):
        taxonomies = []
        level = "safe"
        namespace = "CAPE"
        predicate = "Malscore"
        malscore = raw.get("malscore", 0) or 0
        malfamily = raw.get("malfamily", "unknown") or "unknown"
        if malscore > 6.5:
            level = "malicious"
        elif malscore > 2:
            level = "suspicious"
        taxonomies.append(self.build_taxonomy(level, namespace, predicate, str(malscore)))
        taxonomies.append(self.build_taxonomy(level, namespace, "Malfamily", str(malfamily)))
        return {"taxonomies": taxonomies}

    def run(self):
        Analyzer.run(self)
        try:
            headers = {}
            if self.token:
                headers["Authorization"] = "Token {}".format(self.token)

            task_id = None

            if self.data_type == "file":
                filepath = self.get_param("file", None, "File is missing")
                filename = self.get_param("filename", basename(filepath))
                with open(filepath, "rb") as sample:
                    files = {"file": (filename, sample)}
                    response = requests.post(
                        self.url + "apiv2/tasks/create/file/",
                        files=files, headers=headers, verify=self.verify_ssl
                    )
                if response.status_code == 401:
                    self.error("API token is required or invalid.")
                resp_json = response.json()
                data = resp_json.get("data", resp_json)
                if "task_ids" in data:
                    task_id = data["task_ids"][0]
                elif "task_id" in data:
                    task_id = data["task_id"]
                else:
                    self.error("Could not get task_id. Response: {}".format(resp_json))

            elif self.data_type == "url":
                data_post = {"url": self.get_data()}
                response = requests.post(
                    self.url + "apiv2/tasks/create/url/",
                    data=data_post, headers=headers, verify=self.verify_ssl
                )
                if response.status_code == 401:
                    self.error("API token is required or invalid.")
                resp_json = response.json()
                data = resp_json.get("data", resp_json)
                if "task_ids" in data:
                    task_id = data["task_ids"][0]
                elif "task_id" in data:
                    task_id = data["task_id"]
                else:
                    self.error("Could not get task_id. Response: {}".format(resp_json))

            else:
                self.error("Invalid data type!")

            finished = False
            tries = 0
            while not finished and tries <= 30:
                time.sleep(60)
                response = requests.get(
                    self.url + "apiv2/tasks/view/" + str(task_id) + "/",
                    headers=headers, verify=self.verify_ssl
                )
                resp_json = response.json()
                status = resp_json.get("data", {}).get("status", "")
                if status == "reported":
                    finished = True
                tries += 1

            if not finished:
                self.error("CAPEv2 analysis timed out after 30 minutes")

            response = requests.get(
                self.url + "apiv2/tasks/get/report/" + str(task_id) + "/",
                headers=headers, verify=self.verify_ssl
            )
            resp_json = response.json()

            signatures = [x.get("description", "") for x in resp_json.get("signatures", [])]

            suri_alerts = []
            if "suricata" in resp_json and "alerts" in resp_json["suricata"]:
                for x in resp_json["suricata"]["alerts"]:
                    suri_alerts.append((
                        x.get("signature", ""),
                        x.get("dstip") or x.get("dst_ip", ""),
                        x.get("dstport") or x.get("dst_port", ""),
                        x.get("severity", "")
                    ))

            snort_alerts = []
            if "snort" in resp_json and "alerts" in resp_json["snort"]:
                for x in resp_json["snort"]["alerts"]:
                    snort_alerts.append((
                        x.get("message", ""),
                        x.get("dstip") or x.get("dst_ip", ""),
                        x.get("dstport") or x.get("dst_port", ""),
                        x.get("priority", "")
                    ))

            network = resp_json.get("network", {})
            domains = []
            if network and "domains" in network:
                try:
                    domains = [(x.get("ip"), x.get("domain")) for x in network["domains"]]
                except Exception:
                    domains = network["domains"]

            uri = []
            if network and "http" in network:
                uri = [x.get("uri") for x in network["http"]]

            malscore = resp_json.get("malscore") or resp_json.get("info", {}).get("score", 0)
            malfamily = resp_json.get("malfamily", None)
            target = resp_json.get("target", {})

            if self.data_type == "url":
                yara = target.get("url", "-")
                file_type = "url"
            else:
                file_info = target.get("file", {})
                file_type = "".join([x for x in file_info.get("type", "unknown")])
                yara = [
                    x["name"] + " - " + x["meta"].get("description", "")
                    if "meta" in x else x["name"]
                    for x in file_info.get("yara", [])
                ]

            self.report({
                "signatures": signatures,
                "suricata_alerts": suri_alerts,
                "snort_alerts": snort_alerts,
                "domains": domains,
                "uri": uri,
                "malscore": malscore,
                "malfamily": malfamily,
                "file_type": file_type,
                "yara": yara
            })

        except requests.exceptions.RequestException as e:
            self.error("Request Error: {}".format(str(e)))
        except Exception as e:
            self.unexpectedError(e)


if __name__ == "__main__":
    CAPESandboxAnalyzer().run()
