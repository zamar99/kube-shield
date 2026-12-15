"""Persistent storage checks."""
from ..registry import Fix, Violation, check

NSA = "NSA-CISA: Pod security"
KNOWN_ENCRYPTED_BY_DEFAULT = ("pd.csi.storage.gke.io", "kubernetes.io/gce-pd", "disk.csi.azure.com", "kubernetes.io/azure-disk",
                              "file.csi.azure.com", "kubernetes.io/azure-file")
EBS = ("ebs.csi.aws.com", "kubernetes.io/aws-ebs")


@check("ST-001", "storage", "PersistentVolumes backed by hostPath", "high", ["persistentvolumes"],
       [NSA, "PSS Baseline: HostPath Volumes"],
       why="hostPath volumes expose a node directory and tie data to one node.",
       impact="Pods that claim the volume can read or modify node files.",
       fix=Fix("Use a CSI-backed StorageClass.", "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data}\nspec:\n  storageClassName: standard-rwo\n  accessModes: [ReadWriteOnce]\n  resources: {requests: {storage: 10Gi}}",
               impact="Existing data must be copied to the new volume."))
def hostpath_pv(ctx):
    for pv in ctx.items("persistentvolumes"):
        ctx.evaluated += 1
        if "hostPath" in pv["spec"]:
            yield Violation("PersistentVolume", pv["metadata"]["name"], "", "hostPath " + pv["spec"]["hostPath"].get("path", ""))


@check("ST-002", "storage", "ReadWriteMany volumes", "low", ["persistentvolumes"],
       [NSA],
       why="Volumes mountable by many pods at once widen the blast radius of a compromised workload.",
       impact="One pod can alter data used by many others.",
       fix=Fix("Use ReadWriteOnce (or ReadOnlyMany) unless sharing is required.", "accessModes: [ReadWriteOnce]"),
       confidence="medium")
def rwx(ctx):
    for pv in ctx.items("persistentvolumes"):
        ctx.evaluated += 1
        if "ReadWriteMany" in pv["spec"].get("accessModes", []):
            claim = (pv["spec"].get("claimRef") or {}).get("name", "unbound")
            yield Violation("PersistentVolume", pv["metadata"]["name"], "", f"ReadWriteMany (claim {claim})")


@check("ST-003", "storage", "Storage classes encrypt volumes", "medium", ["storageclasses"],
       [NSA], confidence="medium", verified=False,
       why="Unencrypted volumes expose data if disks or snapshots are copied.",
       impact="Data at rest is readable by anyone with access to the underlying disk.",
       fix=Fix("Enable encryption in the StorageClass parameters.",
               "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: encrypted}\nprovisioner: ebs.csi.aws.com\nparameters:\n  encrypted: \"true\"",
               impact="Applies to new volumes only; existing volumes need to be migrated."))
def encryption(ctx):
    unknown = []
    for sc in ctx.items("storageclasses"):
        ctx.evaluated += 1
        prov = sc.get("provisioner", "")
        if prov in EBS:
            if (sc.get("parameters") or {}).get("encrypted") != "true":
                yield Violation("StorageClass", sc["metadata"]["name"], "", "parameters.encrypted is not true")
        elif prov not in KNOWN_ENCRYPTED_BY_DEFAULT:
            unknown.append(f"{sc['metadata']['name']} ({prov})")
    if unknown:
        ctx.partial.append("encryption cannot be determined for: " + ", ".join(unknown[:5]))


@check("ST-004", "storage", "Released volumes still hold data", "low", ["persistentvolumes"],
       [NSA],
       why="PVs in the Released phase with reclaimPolicy Retain keep old data that no workload owns.",
       impact="Sensitive data can linger and be reattached by mistake.",
       fix=Fix("Wipe and delete the volume once the data is no longer needed.", "", ["kubectl delete pv {name}  # only after verifying the data is disposable"]),
       confidence="medium")
def released(ctx):
    for pv in ctx.items("persistentvolumes"):
        ctx.evaluated += 1
        if pv.get("status", {}).get("phase") == "Released":
            yield Violation("PersistentVolume", pv["metadata"]["name"], "", "phase Released, reclaimPolicy " + pv["spec"].get("persistentVolumeReclaimPolicy", "?"))
