import json

from conftest import REGION

from aws_audit.checks import ecr as ecr_checks


def _push(ecr, repo, tag, layer_bytes=1024 * 1024):
    """Push a minimal image so the repository holds one more image."""
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": 100,
            "digest": "sha256:" + tag.encode().hex().ljust(64, "0"),
        },
        "layers": [
            {
                "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "size": layer_bytes,
                "digest": "sha256:" + tag.encode().hex().ljust(64, "1"),
            }
        ],
    }
    ecr.put_image(repositoryName=repo, imageManifest=json.dumps(manifest), imageTag=tag)


def _repo(aws, name, images):
    ecr = aws.client("ecr", region_name=REGION)
    ecr.create_repository(repositoryName=name)
    for i in range(images):
        _push(ecr, name, f"build-{i}")
    return ecr


def test_large_repository_without_policy_is_reported(aws):
    _repo(aws, "web", ecr_checks.MIN_IMAGES + 1)
    issues = list(ecr_checks.no_lifecycle_policy(aws, REGION))
    assert [i.resource for i in issues] == ["web"]
    assert f"{ecr_checks.MIN_IMAGES + 1} images" in issues[0].message
    assert "no lifecycle policy" in issues[0].message
    assert "counted per image" in issues[0].message


def test_repository_with_policy_passes(aws):
    ecr = _repo(aws, "web", ecr_checks.MIN_IMAGES + 1)
    rule = {
        "rulePriority": 1,
        "description": "keep the last 10",
        "selection": {
            "tagStatus": "any",
            "countType": "imageCountMoreThan",
            "countNumber": 10,
        },
        "action": {"type": "expire"},
    }
    ecr.put_lifecycle_policy(
        repositoryName="web", lifecyclePolicyText=json.dumps({"rules": [rule]})
    )
    assert list(ecr_checks.no_lifecycle_policy(aws, REGION)) == []


def test_small_repository_is_left_alone(aws):
    _repo(aws, "tools", ecr_checks.MIN_IMAGES)
    assert list(ecr_checks.no_lifecycle_policy(aws, REGION)) == []


def test_empty_repository_is_left_alone(aws):
    _repo(aws, "empty", 0)
    assert list(ecr_checks.no_lifecycle_policy(aws, REGION)) == []


def test_only_the_unmanaged_repository_is_reported(aws):
    _repo(aws, "web", ecr_checks.MIN_IMAGES + 1)
    managed = _repo(aws, "api", ecr_checks.MIN_IMAGES + 1)
    managed.put_lifecycle_policy(
        repositoryName="api",
        lifecyclePolicyText=json.dumps(
            {
                "rules": [
                    {
                        "rulePriority": 1,
                        "description": "expire untagged",
                        "selection": {
                            "tagStatus": "untagged",
                            "countType": "sinceImagePushed",
                            "countUnit": "days",
                            "countNumber": 14,
                        },
                        "action": {"type": "expire"},
                    }
                ]
            }
        ),
    )
    assert [i.resource for i in ecr_checks.no_lifecycle_policy(aws, REGION)] == ["web"]
