#!/usr/bin/env python3
"""Render and attack-test the production Helm chart with the pinned Helm binary."""

from __future__ import annotations

import argparse
import copy
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

import phase8_validate_deployment as deployment


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "sms-platform"
KUBERNETES_VERSION = "1.33.5"
PAYLOAD_COMPONENTS = {
    "sms-platform-message-api",
    "sms-platform-pipeline-routing",
    "sms-platform-smpp-server",
}
FULL_PROVIDER_COMPONENTS = {"sms-platform-provider-gateway"}
WEBHOOK_COMPONENT = "sms-platform-pipeline-webhook"
WEBHOOK_SECRET_DIRECTORY = "/var/run/secrets/sms-platform/webhook"
OUTBOX_COMPONENT = "sms-platform-pipeline-outbox"
OUTBOX_WORKER_INSTANCE_ID = "OUTBOX_WORKER_INSTANCE_ID"
MEDIA_GATEWAY_COMPONENT = "sms-platform-media-gateway"


class HelmAcceptanceError(RuntimeError):
    pass


def run_helm(
    helm: Path,
    arguments: list[str],
    environment: dict[str, str],
    *,
    expected_failure: str | None = None,
) -> str:
    completed = subprocess.run(
        [str(helm), *arguments],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    combined = completed.stdout + completed.stderr
    if expected_failure is not None:
        if completed.returncode == 0:
            raise HelmAcceptanceError(f"Helm unexpectedly accepted invalid values: {' '.join(arguments)}")
        if expected_failure not in combined:
            raise HelmAcceptanceError(
                f"Helm failed for the wrong reason; expected {expected_failure!r}, output={combined[-2000:]!r}"
            )
        return combined
    if completed.returncode != 0:
        raise HelmAcceptanceError(f"Helm command failed: {combined[-4000:]}")
    return completed.stdout


def template(
    helm: Path,
    environment: dict[str, str],
    release: str,
    values: Path,
    extra: list[str],
) -> list[dict[str, Any]]:
    output = run_helm(
        helm,
        [
            "template",
            release,
            str(CHART),
            "-f",
            str(values),
            "--kube-version",
            KUBERNETES_VERSION,
            *extra,
        ],
        environment,
    )
    documents = [item for item in yaml.safe_load_all(output) if item is not None]
    if not documents or not all(isinstance(item, dict) for item in documents):
        raise HelmAcceptanceError("Helm output did not contain only Kubernetes objects")
    return documents


def deployments(documents: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    selected = {
        item["metadata"]["name"]: item
        for item in documents
        if item.get("kind") == "Deployment"
    }
    expected = {
        f"sms-platform-{name}"
        for name, component in deployment.load_yaml(CHART / "values.yaml")["components"].items()
        if component["enabled"]
    }
    if set(selected) != expected:
        raise HelmAcceptanceError(
            f"Deployment inventory mismatch: expected={sorted(expected)}, got={sorted(selected)}"
        )
    return selected


def container(item: dict[str, Any]) -> dict[str, Any]:
    containers = item["spec"]["template"]["spec"]["containers"]
    if len(containers) != 1:
        raise HelmAcceptanceError(f"{item['metadata']['name']} must have exactly one container")
    return containers[0]


def runtime_secret_names(item: dict[str, Any]) -> list[str]:
    return [entry["secretRef"]["name"] for entry in container(item).get("envFrom", []) if "secretRef" in entry]


def assert_runtime_secret(item: dict[str, Any]) -> None:
    component_name = item["metadata"]["name"].removeprefix("sms-platform-")
    expected = deployment.expected_runtime_secret_name(component_name)
    site_role = item["metadata"]["labels"]["sms-platform.io/site-role"]
    expected_names = [expected] if expected and item["spec"]["replicas"] > 0 and site_role == "primary" else []
    actual_names = runtime_secret_names(item)
    if actual_names != expected_names:
        raise HelmAcceptanceError(f"{item['metadata']['name']} runtime Secrets: expected={expected_names}, got={actual_names}")


def provider_secret(item: dict[str, Any]) -> dict[str, Any] | None:
    for volume in item["spec"]["template"]["spec"].get("volumes", []):
        if volume.get("name") == "provider-credentials":
            return volume.get("secret")
    return None


def provider_environment(item: dict[str, Any]) -> set[str]:
    return {
        value["name"]
        for value in container(item).get("env", [])
        if value.get("name", "").startswith("PROVIDER_")
    }


def assert_runtime_image_contract(item: dict[str, Any], values: dict[str, Any]) -> None:
    component_name = item["metadata"]["name"].removeprefix("sms-platform-")
    expected_image_name = deployment.COMPONENT_IMAGES[component_name]
    expected_image = values["images"][expected_image_name]
    actual = container(item)
    if actual["image"] != f'{expected_image["repository"]}@{expected_image["digest"]}':
        raise HelmAcceptanceError(f"{item['metadata']['name']} uses the wrong digest-only image")
    if actual.get("command") != deployment.IMAGE_COMMANDS[expected_image_name]:
        raise HelmAcceptanceError(f"{item['metadata']['name']} uses an executable absent from its image")
    runtime_environment = {
        value["name"]: value.get("value")
        for value in actual.get("env", [])
    }
    for variable in ("RUNNING_IMAGE_DIGEST", "EXPECTED_IMAGE_DIGEST"):
        if runtime_environment.get(variable) != expected_image["digest"]:
            raise HelmAcceptanceError(f"{item['metadata']['name']} has a mismatched {variable}")


def assert_payload_projection(item: dict[str, Any]) -> None:
    secret = provider_secret(item)
    if secret is None:
        raise HelmAcceptanceError(f"{item['metadata']['name']} lacks its payload-only projection")
    if secret.get("items") != [{"key": "payload-aead-key", "path": "payload-aead-key"}]:
        raise HelmAcceptanceError(f"{item['metadata']['name']} can see more than payload-aead-key")
    if provider_environment(item) != {"PROVIDER_CREDENTIAL_REF", "PROVIDER_SECRET_DIRECTORY"}:
        raise HelmAcceptanceError(f"{item['metadata']['name']} has unexpected provider environment")


def assert_no_provider_projection(item: dict[str, Any]) -> None:
    environment = provider_environment(item)
    allowed_passive = environment == {"PROVIDER_MODE"} and next(
        value.get("value") for value in container(item).get("env", []) if value.get("name") == "PROVIDER_MODE"
    ) == "disabled"
    if provider_secret(item) is not None or (environment and not allowed_passive):
        raise HelmAcceptanceError(f"{item['metadata']['name']} unexpectedly receives provider material")


def standby_secret_key_environment(item: dict[str, Any]) -> dict[str, dict[str, str]]:
    return {
        value["name"]: value["valueFrom"]["secretKeyRef"]
        for value in container(item).get("env", [])
        if value.get("name") in {"DATABASE_URL", "OTEL_EXPORTER_OTLP_ENDPOINT"}
    }


def network_policies(documents: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {
        item["metadata"]["name"]: item
        for item in documents
        if item.get("kind") == "NetworkPolicy"
    }


def policy_ip_blocks(policy: dict[str, Any]) -> set[str]:
    return {
        target["ipBlock"]["cidr"]
        for rule in policy["spec"].get("egress", [])
        for target in rule.get("to", [])
        if "ipBlock" in target
    }

def assert_media_gateway_fenced(
    item: dict[str, Any],
    policy: dict[str, Any],
) -> None:
    if item["spec"]["replicas"] != 0:
        raise HelmAcceptanceError("media-gateway replicas must remain zero")
    actual = container(item)
    dmd_environment = {
        value["name"]: value.get("value")
        for value in actual.get("env", [])
        if value.get("name", "").startswith("DMD_")
    }
    if dmd_environment != {"DMD_MODE": "disabled"}:
        raise HelmAcceptanceError(
            f"media-gateway DMD environment is not exactly disabled: {dmd_environment!r}"
        )
    if runtime_secret_names(item):
        raise HelmAcceptanceError("media-gateway unexpectedly projects its inventory-only runtime Secret")
    if policy["spec"].get("egress") != []:
        raise HelmAcceptanceError("media-gateway NetworkPolicy egress is not exactly empty")


def webhook_signing_secret(item: dict[str, Any]) -> dict[str, Any] | None:
    for volume in item["spec"]["template"]["spec"].get("volumes", []):
        if volume.get("name") == "webhook-signing-keys":
            return volume.get("secret")
    return None


def webhook_secret_environment(item: dict[str, Any]) -> dict[str, Any]:
    return {
        value["name"]: value.get("value")
        for value in container(item).get("env", [])
        if value.get("name") == "WEBHOOK_SECRET_DIRECTORY"
    }


def webhook_secret_mounts(item: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        mount
        for mount in container(item).get("volumeMounts", [])
        if mount.get("name") == "webhook-signing-keys"
    ]


def assert_webhook_signing_projection(item: dict[str, Any], expected_secret: str) -> None:
    secret = webhook_signing_secret(item)
    if secret != {"secretName": expected_secret, "defaultMode": 0o440}:
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} webhook Secret projection is not exact: {secret!r}"
        )
    expected_mount = {
        "name": "webhook-signing-keys",
        "mountPath": WEBHOOK_SECRET_DIRECTORY,
        "readOnly": True,
    }
    if webhook_secret_mounts(item) != [expected_mount]:
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} webhook Secret mount is not exact"
        )
    if webhook_secret_environment(item) != {
        "WEBHOOK_SECRET_DIRECTORY": WEBHOOK_SECRET_DIRECTORY
    }:
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} webhook Secret environment is not canonical"
        )


def assert_no_webhook_signing_projection(item: dict[str, Any]) -> None:
    if (
        webhook_signing_secret(item) is not None
        or webhook_secret_mounts(item)
        or webhook_secret_environment(item)
    ):
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} unexpectedly receives webhook signing material"
        )


def outbox_worker_identity_environment(item: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        value
        for value in container(item).get("env", [])
        if value.get("name") == OUTBOX_WORKER_INSTANCE_ID
    ]


def assert_outbox_worker_identity(item: dict[str, Any]) -> None:
    expected = [
        {
            "name": OUTBOX_WORKER_INSTANCE_ID,
            "valueFrom": {
                "fieldRef": {
                    "apiVersion": "v1",
                    "fieldPath": "metadata.uid",
                }
            },
        }
    ]
    actual = outbox_worker_identity_environment(item)
    if actual != expected:
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} worker identity projection is not exact: {actual!r}"
        )


def assert_no_outbox_worker_identity(item: dict[str, Any]) -> None:
    if outbox_worker_identity_environment(item):
        raise HelmAcceptanceError(
            f"{item['metadata']['name']} unexpectedly receives outbox worker identity"
        )


def write_fixture(path: Path) -> dict[str, Any]:
    values = deployment.production_fixture(deployment.load_yaml(CHART / "values.yaml"))
    values["providerCredentialsSecretRef"]["rootCAKey"] = "provider-root-ca.pem"
    migrations = sorted((ROOT / "supabase" / "migrations").glob("[0-9]" * 14 + "_*.sql"))
    if not migrations:
        raise HelmAcceptanceError("no migrations found")
    values["global"]["expectedMigrationVersion"] = migrations[-1].name[:14]
    path.write_text(yaml.safe_dump(values, sort_keys=True), encoding="utf-8")
    return values


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--helm", type=Path, required=True)
    args = parser.parse_args()
    helm = args.helm.resolve()
    if not helm.is_file() or not os.access(helm, os.X_OK):
        raise HelmAcceptanceError(f"pinned Helm binary is not executable: {helm}")

    with tempfile.TemporaryDirectory(prefix="sms-platform-helm-acceptance-") as temporary:
        temporary_path = Path(temporary)
        values = temporary_path / "production-fixture.yaml"
        fixture_values = write_fixture(values)
        environment = os.environ.copy()
        for name in ("HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"):
            directory = temporary_path / name.lower()
            directory.mkdir()
            environment[name] = str(directory)

        version = run_helm(helm, ["version", "--short"], environment).strip()
        if version != "v4.2.3+g43e8b7f":
            raise HelmAcceptanceError(f"unexpected Helm version: {version}")

        run_helm(
            helm,
            [
                "lint",
                str(CHART),
                "-f",
                str(values),
                "--set-string",
                "global.activationStage=api",
            ],
            environment,
        )

        api = deployments(
            template(
                helm,
                environment,
                "sms-api",
                values,
                ["--set-string", "global.activationStage=api"],
            )
        )
        assert_payload_projection(api["sms-platform-message-api"])
        for name, item in api.items():
            assert_runtime_image_contract(item, fixture_values)
            assert_runtime_secret(item)
            assert_no_webhook_signing_projection(item)
            assert_no_outbox_worker_identity(item)
            if name == "sms-platform-message-api":
                continue
            assert_no_provider_projection(item)

        run_helm(
            helm,
            [
                "template", "sms-api-missing-runtime-secret", str(CHART), "-f", str(values),
                "--set-string", "global.activationStage=api",
                "--set-string", "components.message-api.runtimeSecretRef.name=",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="components.message-api.runtimeSecretRef.name is required at the primary site",
        )

        run_helm(
            helm,
            [
                "template", "sms-api-duplicate-runtime-secret", str(CHART), "-f", str(values),
                "--set-string", "global.activationStage=api",
                "--set-string", "components.message-api.runtimeSecretRef.name=runtime-svc-control-api-control-api",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="components.message-api.runtimeSecretRef.name must be unique per enabled backend workload",
        )

        run_helm(
            helm,
            [
                "template",
                "sms-api-invalid",
                str(CHART),
                "-f",
                str(values),
                "--set-string",
                "global.activationStage=api",
                "--set-string",
                "providerCredentialsSecretRef.name=",
                "--kube-version",
                KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="provider credential Secret reference required when provider material processing is active",
        )

        async_render = template(
            helm,
            environment,
            "sms-async",
            values,
            [
                "--set-string",
                "global.activationStage=async",
                "--set",
                "global.externalSideEffectsEnabled=true",
                "--set",
                "global.globalKillSwitch=false",
                "--set",
                "global.providerKillSwitch=false",
            ],
        )
        async_documents = deployments(async_render)
        for item in async_documents.values():
            assert_runtime_image_contract(item, fixture_values)
            assert_runtime_secret(item)
        outbox = async_documents[OUTBOX_COMPONENT]
        if outbox["spec"]["replicas"] != 3:
            raise HelmAcceptanceError("pipeline-outbox must render exactly three active replicas")
        assert_outbox_worker_identity(outbox)
        for name, item in async_documents.items():
            if name != OUTBOX_COMPONENT:
                assert_no_outbox_worker_identity(item)

        assert_webhook_signing_projection(
            async_documents[WEBHOOK_COMPONENT],
            fixture_values["webhookSigningSecretRef"]["name"],
        )
        for name, item in async_documents.items():
            if name != WEBHOOK_COMPONENT:
                assert_no_webhook_signing_projection(item)
        for name in PAYLOAD_COMPONENTS:
            assert_payload_projection(async_documents[name])
        gateway = async_documents["sms-platform-provider-gateway"]
        secret = provider_secret(gateway)
        if secret is None or "items" in secret:
            raise HelmAcceptanceError("provider gateway does not receive the full provider Secret")
        if provider_environment(gateway) != {
            "PROVIDER_CREDENTIAL_REF",
            "PROVIDER_ROOT_CA_FILE",
            "PROVIDER_SECRET_DIRECTORY",
        }:
            raise HelmAcceptanceError("provider gateway environment does not match the full projection")
        for name, item in async_documents.items():
            if name in PAYLOAD_COMPONENTS | FULL_PROVIDER_COMPONENTS:
                continue
            assert_no_provider_projection(item)
        assert_media_gateway_fenced(
            async_documents[MEDIA_GATEWAY_COMPONENT],
            network_policies(async_render)["sms-platform-media-gateway-explicit"],
        )

        run_helm(
            helm,
            [
                "template", "sms-media-scale-attack", str(CHART), "-f", str(values),
                "--set", "components.media-gateway.replicas=1",
                "--skip-schema-validation",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="media-gateway replicas must remain zero until the production composition root is reviewed",
        )

        run_helm(
            helm,
            [
                "template", "sms-image-repository-alias-attack", str(CHART), "-f", str(values),
                "--set-string", "images.media-gateway.repository=registry.invalid/sms/control-api",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="images.media-gateway.repository must end with its exact logical image name",
        )

        run_helm(
            helm,
            [
                "template", "sms-image-digest-alias-attack", str(CHART), "-f", str(values),
                "--set-string", f"images.media-gateway.digest={fixture_values['images']['control-api']['digest']}",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="images.media-gateway.digest is reused across production images",
        )

        run_helm(
            helm,
            [
                "template", "sms-async-missing-webhook-signing", str(CHART), "-f", str(values),
                "--set-string", "global.activationStage=async",
                "--set", "global.externalSideEffectsEnabled=true",
                "--set-string", "webhookSigningSecretRef.name=",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="active pipeline-webhook signing Secret reference is required",
        )

        run_helm(
            helm,
            [
                "template", "sms-async-reused-webhook-signing", str(CHART), "-f", str(values),
                "--set-string", "global.activationStage=async",
                "--set", "global.externalSideEffectsEnabled=true",
                "--set-string",
                "webhookSigningSecretRef.name=runtime-svc-routing-pipeline-webhook",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="webhook signing Secret must be distinct from workload runtime Secrets",
        )

        run_helm(
            helm,
            [
                "template", "sms-async-provider-webhook-signing", str(CHART), "-f", str(values),
                "--set-string", "global.activationStage=async",
                "--set", "global.externalSideEffectsEnabled=true",
                "--set-string", "webhookSigningSecretRef.name=external-provider-credentials",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="webhook signing Secret must be distinct from provider credentials",
        )

        run_helm(
            helm,
            [
                "template",
                "sms-primary-component-remap-attack",
                str(CHART),
                "-f",
                str(values),
                "--set-string",
                "components.provider-gateway.image=web",
                "--skip-schema-validation",
                "--kube-version",
                KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="component provider-gateway immutable contract drift",
        )

        primary_component_attacks = {
            "image": "provider-gateway",
            "port": 8084,
            "activationStage": "provider",
            "providerCredentials": True,
            "dependencies": ["database", "otel", "allowedGateway"],
        }
        for field, value in primary_component_attacks.items():
            attack_values = copy.deepcopy(fixture_values)
            attack_values["components"]["control-api"][field] = value
            attack_overlay = temporary_path / f"primary-control-api-{field}-attack.yaml"
            attack_overlay.write_text(
                yaml.safe_dump(attack_values, sort_keys=True),
                encoding="utf-8",
            )
            run_helm(
                helm,
                [
                    "template",
                    f"sms-primary-control-api-{field.lower()}-attack",
                    str(CHART),
                    "-f",
                    str(attack_overlay),
                    "--skip-schema-validation",
                    "--kube-version",
                    KUBERNETES_VERSION,
                ],
                environment,
                expected_failure="component control-api immutable contract drift",
            )

        run_helm(
            helm,
            [
                "template",
                "sms-primary-component-inventory-attack",
                str(CHART),
                "-f",
                str(values),
                "--set-json",
                'components.unreviewed={"enabled":true,"image":"web"}',
                "--skip-schema-validation",
                "--kube-version",
                KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="component inventory immutable contract drift",
        )

        dr_values = copy.deepcopy(deployment.load_yaml(CHART / "values-dr.yaml"))
        dr_values["global"]["siteID"] = "production-dr"
        dr_values["standbyDatabaseSecretRef"] = {
            "name": deployment.WARM_STANDBY_DATABASE_SECRET_NAME,
            "key": deployment.WARM_STANDBY_DATABASE_SECRET_KEY,
        }
        dr_overlay = temporary_path / "dr-overlay.yaml"
        dr_overlay.write_text(yaml.safe_dump(dr_values, sort_keys=True), encoding="utf-8")
        dr_documents = template(helm, environment, "sms-dr", values, ["-f", str(dr_overlay)])
        dr = deployments(dr_documents)
        expected_standby_replicas = {
            "sms-platform-web": 1,
            "sms-platform-provider-gateway": 1,
        }
        for name, item in dr.items():
            expected_replicas = expected_standby_replicas.get(name, 0)
            if item["spec"]["replicas"] != expected_replicas:
                raise HelmAcceptanceError(
                    f"{name} standby replicas: expected={expected_replicas}, got={item['spec']['replicas']}"
                )
            assert_no_provider_projection(item)
            assert_no_webhook_signing_projection(item)
            assert_no_outbox_worker_identity(item)
            assert_runtime_secret(item)
            if name != "sms-platform-provider-gateway" and standby_secret_key_environment(item):
                raise HelmAcceptanceError(f"{name} unexpectedly receives standby dependency keys")

        standby_provider = dr["sms-platform-provider-gateway"]
        expected_standby_keys = {
            "DATABASE_URL": {
                "name": deployment.WARM_STANDBY_DATABASE_SECRET_NAME,
                "key": deployment.WARM_STANDBY_DATABASE_SECRET_KEY,
            },
            "OTEL_EXPORTER_OTLP_ENDPOINT": {
                "name": fixture_values["network"]["externalDependencies"]["otel"]["secretRef"]["name"],
                "key": "OTEL_EXPORTER_OTLP_ENDPOINT",
            },
        }
        if standby_secret_key_environment(standby_provider) != expected_standby_keys:
            raise HelmAcceptanceError("passive provider gateway receives more than the exact DB/OTel keys")

        policies = network_policies(dr_documents)
        expected_standby_cidrs = {
            fixture_values["network"]["externalDependencies"][name]["cidrs"][0]
            for name in ("database", "otel")
        }
        provider_policy = policies["sms-platform-provider-gateway-explicit"]
        if policy_ip_blocks(provider_policy) != expected_standby_cidrs:
            raise HelmAcceptanceError("passive provider gateway egress is not exactly DB plus OTel")
        for name, policy in policies.items():
            if name == "sms-platform-provider-gateway-explicit":
                continue
            if policy_ip_blocks(policy):
                raise HelmAcceptanceError(f"{name} unexpectedly has standby data-plane egress")
        assert_media_gateway_fenced(
            dr[MEDIA_GATEWAY_COMPONENT],
            policies["sms-platform-media-gateway-explicit"],
        )
        for policy in policies.values():
            for rule in policy["spec"].get("ingress", []):
                for source in rule.get("from", []):
                    labels = source.get("namespaceSelector", {}).get("matchLabels", {})
                    if labels == fixture_values["network"]["ingressController"]["namespaceLabels"]:
                        raise HelmAcceptanceError(f"{policy['metadata']['name']} opens standby public ingress")

        ipv6_dr_documents = template(
            helm,
            environment,
            "sms-dr-ipv6",
            values,
            [
                "-f",
                str(dr_overlay),
                "--set-string",
                "network.externalDependencies.otel.cidrs[0]=fc00::/120",
            ],
        )
        ipv6_provider_policy = network_policies(ipv6_dr_documents)[
            "sms-platform-provider-gateway-explicit"
        ]
        if "fc00::/120" not in policy_ip_blocks(ipv6_provider_policy):
            raise HelmAcceptanceError("minimum narrow ULA /120 standby dependency was not accepted")

        warm_component_attacks = {
            "web": {
                "enabled": False,
                "image": "provider-gateway",
                "command": ["/app/service"],
                "args": [],
                "mode": "report",
                "activationStage": "provider",
                "port": 8084,
                "publicIngress": False,
                "sideEffect": True,
                "providerCredentials": True,
                "providerPayloadKey": True,
                "dependencies": ["database", "otel"],
            },
            "provider-gateway": {
                "enabled": False,
                "image": "web",
                "command": ["/usr/sbin/nginx"],
                "args": ["--unsafe"],
                "mode": "outbox",
                "activationStage": "api",
                "port": 8080,
                "publicIngress": True,
                "sideEffect": False,
                "providerCredentials": False,
                "providerPayloadKey": True,
                "dependencies": ["database", "otel"],
            },
        }
        for component_name, mutations in warm_component_attacks.items():
            for field, value in mutations.items():
                attack_values = copy.deepcopy(dr_values)
                attack_values["components"][component_name][field] = value
                attack_overlay = temporary_path / f"dr-{component_name}-{field}-attack.yaml"
                attack_overlay.write_text(
                    yaml.safe_dump(attack_values, sort_keys=True),
                    encoding="utf-8",
                )
                run_helm(
                    helm,
                    [
                        "template",
                        f"sms-dr-{component_name}-{field.lower()}-attack",
                        str(CHART),
                        "-f",
                        str(values),
                        "-f",
                        str(attack_overlay),
                        "--skip-schema-validation",
                        "--kube-version",
                        KUBERNETES_VERSION,
                    ],
                    environment,
                    expected_failure=f"component {component_name} immutable contract drift",
                )

        run_helm(
            helm,
            [
                "template",
                "sms-dr-invalid",
                str(CHART),
                "-f",
                str(values),
                "-f",
                str(dr_overlay),
                "--set-string",
                "providerCredentialsSecretRef.name=forbidden-provider-secret",
                "--kube-version",
                KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="standby/restore must not reference provider credentials",
        )

        run_helm(
            helm,
            [
                "template", "sms-dr-invalid-webhook-signing", str(CHART), "-f", str(values),
                "-f", str(dr_overlay),
                "--set-string", "webhookSigningSecretRef.name=forbidden-webhook-secret",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="standby/restore must not reference webhook signing secrets",
        )

        run_helm(
            helm,
            [
                "template", "sms-dr-worker-scale-attack", str(CHART), "-f", str(values),
                "-f", str(dr_overlay),
                "--set", "components.pipeline-outbox.replicas=1",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="standby/restore component pipeline-outbox configured replicas must remain zero",
        )

        run_helm(
            helm,
            [
                "template", "sms-dr-kill-switch-attack", str(CHART), "-f", str(values),
                "-f", str(dr_overlay),
                "--set", "global.providerKillSwitch=false",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="warm standby kill switches must remain enabled",
        )

        run_helm(
            helm,
            [
                "template", "sms-dr-public-db-egress-attack", str(CHART), "-f", str(values),
                "-f", str(dr_overlay),
                "--set-string", "network.externalDependencies.database.cidrs[0]=203.0.113.0/28",
                "--skip-schema-validation",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="warm standby dependency database requires a narrow private RFC1918/ULA CIDR",
        )

        aggregate_cidr_attack = deployment.recursive_merge(fixture_values, dr_values)
        aggregate_cidr_attack["network"]["externalDependencies"]["database"][
            "cidrs"
        ] = [f"10.250.0.{offset}/28" for offset in range(0, 256, 16)]
        aggregate_cidr_overlay = temporary_path / "dr-aggregate-db-cidr-attack.yaml"
        aggregate_cidr_overlay.write_text(
            yaml.safe_dump(aggregate_cidr_attack, sort_keys=True),
            encoding="utf-8",
        )
        run_helm(
            helm,
            [
                "template",
                "sms-dr-aggregate-db-cidr-attack",
                str(CHART),
                "-f",
                str(values),
                "-f",
                str(aggregate_cidr_overlay),
                "--skip-schema-validation",
                "--kube-version",
                KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="warm standby dependency database permits at most four narrow CIDRs",
        )

        dependency_attacks = (
            (
                "broad-db-cidr",
                ["--set-string", "network.externalDependencies.database.cidrs[0]=10.0.0.0/8"],
                "warm standby dependency database requires a narrow private RFC1918/ULA CIDR",
            ),
            (
                "broad-otel-ula",
                ["--set-string", "network.externalDependencies.otel.cidrs[0]=fc00::/7"],
                "warm standby dependency otel requires a narrow private RFC1918/ULA CIDR",
            ),
            (
                "database-port",
                ["--set-json", "network.externalDependencies.database.ports=[443]"],
                "warm standby database dependency contract drift",
            ),
            (
                "otel-port",
                ["--set-json", "network.externalDependencies.otel.ports=[2775]"],
                "warm standby OTel dependency contract drift",
            ),
            (
                "database-key",
                ["--set-string", "network.externalDependencies.database.secretRef.key=REDPANDA_BROKERS"],
                "warm standby database dependency contract drift",
            ),
            (
                "otel-key",
                ["--set-string", "network.externalDependencies.otel.secretRef.key=PROVIDER_CREDENTIAL_REF"],
                "warm standby OTel dependency contract drift",
            ),
        )
        for attack_name, mutation, expected_failure in dependency_attacks:
            run_helm(
                helm,
                [
                    "template",
                    f"sms-dr-{attack_name}-attack",
                    str(CHART),
                    "-f",
                    str(values),
                    "-f",
                    str(dr_overlay),
                    *mutation,
                    "--skip-schema-validation",
                    "--kube-version",
                    KUBERNETES_VERSION,
                ],
                environment,
                expected_failure=expected_failure,
            )

        run_helm(
            helm,
            [
                "template", "sms-dr-reused-dependency-secret-attack", str(CHART), "-f", str(values),
                "-f", str(dr_overlay),
                "--set-string", "network.externalDependencies.otel.secretRef.name=external-database",
                "--kube-version", KUBERNETES_VERSION,
            ],
            environment,
            expected_failure="warm standby database and OTel Secret references must be distinct",
        )

        standby_secret_attacks = (
            (
                "missing-standby-database-secret",
                ["--set-string", "standbyDatabaseSecretRef.name="],
                "warm standby dedicated database Secret reference is required",
            ),
            (
                "wrong-standby-database-key",
                ["--set-string", "standbyDatabaseSecretRef.key=DATABASE_URL"],
                "warm standby dedicated database Secret key must be STANDBY_DATABASE_URL",
            ),
            (
                "reused-standby-database-secret",
                [
                    "--set-string",
                    "standbyDatabaseSecretRef.name=external-database",
                ],
                "warm standby dedicated database Secret must be distinct from dependency Secrets",
            ),
        )
        for attack_name, mutation, expected_failure in standby_secret_attacks:
            run_helm(
                helm,
                [
                    "template",
                    f"sms-dr-{attack_name}-attack",
                    str(CHART),
                    "-f",
                    str(values),
                    "-f",
                    str(dr_overlay),
                    *mutation,
                    "--skip-schema-validation",
                    "--kube-version",
                    KUBERNETES_VERSION,
                ],
                environment,
                expected_failure=expected_failure,
            )

    print(
        "Helm render acceptance: PASS "
        "(v4.2.3, Kubernetes 1.33.5, per-workload runtime Secrets, provider split, fenced warm application plane)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
