#!/usr/bin/env python3
"""launch.py: the two AWS calls the M2 spikes make through boto3, because
the AWS CLI 2.27 cannot send CpuOptions.NestedVirtualization.

    launch.py check                                   boto3 can ask for nested virtualization?
    launch.py run --name N --type T --ami-param P --userdata F --sg SG
                  --root-dev D --disk-gb G [--nested] [--enclave] --tag k=v ...
    launch.py presign-put --bucket B --key K [--content-type T]
                                                      a SigV4 link the machine PUTs to; with
                                                      T, the PUT must send Content-Type T

With --dry-run, run and presign-put import nothing from boto3 and make no
call: they print what they would send and a placeholder answer. Every
instance, volume and network interface carries the --tag tags. The user
data is gzipped (EC2 takes 16 KB; cloud-init unpacks it). A machine powers
off at its own deadline (the user data's shutdown), and powering off
terminates it.
"""
import argparse
import gzip
import json
import sys
import uuid

REGION = "us-east-1"


def tags_of(pairs):
    out = []
    for p in pairs:
        k, sep, v = p.partition("=")
        if not sep or not k:
            raise SystemExit("launch.py: tag %r is not key=value" % p)
        out.append({"Key": k, "Value": v})
    return out


def run_kwargs(a, ami, userdata, token):
    tags = tags_of(a.tag)
    kw = {
        # One token per launch: when boto3 retries the call (a timeout, a
        # throttle), EC2 hands back the machine it already started instead of
        # starting a second one.
        "ClientToken": token,
        "ImageId": ami, "InstanceType": a.type, "MinCount": 1, "MaxCount": 1,
        "InstanceInitiatedShutdownBehavior": "terminate",
        "SecurityGroupIds": [a.sg],
        "UserData": userdata,
        "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
        "BlockDeviceMappings": [{"DeviceName": a.root_dev, "Ebs": {
            "VolumeSize": a.disk_gb, "VolumeType": "gp3", "DeleteOnTermination": True}}],
        "TagSpecifications": [{"ResourceType": rt, "Tags": tags}
                              for rt in ("instance", "volume", "network-interface")],
    }
    if a.nested:
        kw["CpuOptions"] = {"NestedVirtualization": "enabled"}
    if a.enclave:
        kw["EnclaveOptions"] = {"Enabled": True}
    return kw


def cmd_run(a):
    raw = open(a.userdata, "rb").read()
    # At most 64 ASCII characters (EC2's limit).
    token = ("%s-%s" % (a.name[:30], uuid.uuid4().hex))[:64]
    if a.dry_run:
        kw = run_kwargs(a, "<ssm:%s>" % a.ami_param, "<gzip of %s: %d bytes>" % (a.userdata, len(gzip.compress(raw))), token)
        print("dry-run: ssm.get_parameter(Name=%r)" % a.ami_param, file=sys.stderr)
        print("dry-run: ec2.run_instances(%s)" % json.dumps(kw, sort_keys=True), file=sys.stderr)
        print("i-dry-%s" % a.name)
        return 0
    import boto3
    ssm = boto3.client("ssm", region_name=REGION)
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ssm.get_parameter(Name=a.ami_param)["Parameter"]["Value"]
    r = ec2.run_instances(**run_kwargs(a, ami, gzip.compress(raw), token))
    print(r["Instances"][0]["InstanceId"])
    return 0


def presign_params(a):
    """put_object's Params: the bucket, the key and, with --content-type,
    the one Content-Type the PUT must then send."""
    p = {"Bucket": a.bucket, "Key": a.key}
    if a.content_type:
        p["ContentType"] = a.content_type
    return p


def s3_client():
    """An S3 client that signs links with SigV4. boto3's default for S3 in
    us-east-1 is still SigV2, whose signature always covers the request's
    Content-Type: a link signed with none refuses a PUT that sends one, and
    Python's urllib sends one with every body. A SigV4 link signs the host
    only, or the Content-Type too when it is in the link's Params."""
    import boto3
    import botocore.config
    return boto3.client("s3", region_name=REGION, config=botocore.config.Config(
        signature_version="s3v4", s3={"addressing_style": "virtual"}))


def cmd_presign_put(a):
    params = presign_params(a)
    if a.dry_run:
        print("dry-run: s3.generate_presigned_url(put_object, Params=%s, ExpiresIn=%d) signed with s3v4"
              % (json.dumps(params, sort_keys=True), a.expires), file=sys.stderr)
        print("https://%s.s3.amazonaws.com/%s?X-Amz-Signature=dry" % (a.bucket, a.key))
        return 0
    print(s3_client().generate_presigned_url("put_object", Params=params, ExpiresIn=a.expires))
    return 0


def cmd_check(_a):
    try:
        import botocore.session
    except ImportError:
        print("launch.py: no boto3 here; set AEROL_PYTHON to a python that has a new boto3", file=sys.stderr)
        return 2
    m = botocore.session.get_session().get_service_model("ec2")
    if "NestedVirtualization" not in m.shape_for("CpuOptionsRequest").members:
        print("launch.py: this boto3 cannot ask for nested virtualization; update it", file=sys.stderr)
        return 2
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--name", required=True)
    r.add_argument("--type", required=True)
    r.add_argument("--ami-param", required=True)
    r.add_argument("--userdata", required=True)
    r.add_argument("--sg", required=True)
    r.add_argument("--root-dev", required=True)
    r.add_argument("--disk-gb", type=int, required=True)
    r.add_argument("--nested", action="store_true")
    r.add_argument("--enclave", action="store_true")
    r.add_argument("--tag", action="append", default=[])
    r.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("presign-put")
    p.add_argument("--bucket", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--expires", type=int, default=14400)
    p.add_argument("--content-type", default="")
    p.add_argument("--dry-run", action="store_true")
    sub.add_parser("check")
    a = ap.parse_args(argv)
    return {"run": cmd_run, "presign-put": cmd_presign_put, "check": cmd_check}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
