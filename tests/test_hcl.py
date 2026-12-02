import pytest

from tf_backend_lint.hcl import HCLSyntaxError, Value, parse, strip_noise


def test_strip_noise_keeps_offsets_and_line_numbers():
    source = 'a = 1 # trailing\n# whole line\nb = 2\n'
    clean = strip_noise(source)
    assert len(clean) == len(source)
    assert clean.count("\n") == source.count("\n")
    assert "trailing" not in clean
    assert "b = 2" in clean


def test_commented_out_backend_is_invisible():
    source = """
# terraform {
#   backend "s3" {
#     bucket = "old"
#   }
# }
/*
terraform {
  backend "s3" {
    bucket = "also-old"
  }
}
*/
terraform {
  backend "s3" {
    bucket = "real"
  }
}
"""
    blocks = parse(source)
    backends = [b for top in blocks for b in top.find("backend")]
    assert len(backends) == 1
    assert backends[0].args["bucket"].literal == "real"


def test_heredoc_body_is_not_configuration():
    source = '''
resource "aws_s3_object" "doc" {
  content = <<-EOT
    terraform {
      backend "s3" {
        bucket = "from-a-document"
      }
    }
  EOT
}

terraform {
  backend "s3" {
    bucket = "real"
  }
}
'''
    blocks = parse(source)
    backends = [b for top in blocks for b in top.find("backend")]
    assert len(backends) == 1
    assert backends[0].args["bucket"].literal == "real"


def test_hash_inside_string_is_not_a_comment():
    blocks = parse('terraform {\n  backend "s3" {\n    key = "a#b/terraform.tfstate"\n  }\n}\n')
    backend = blocks[0].first("backend")
    assert backend.args["key"].literal == "a#b/terraform.tfstate"


def test_nested_blocks_and_labels():
    source = '''
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}
'''
    block = parse(source)[0]
    assert block.type == "resource"
    assert block.labels == ["aws_s3_bucket_versioning", "state"]
    assert block.address == "resource.aws_s3_bucket_versioning.state"
    inner = block.first("versioning_configuration")
    assert inner.args["status"].literal == "Enabled"


def test_backend_line_number_is_the_block_line():
    source = (
        'terraform {\n  required_version = ">= 1.10"\n\n'
        '  backend "s3" {\n    bucket = "b"\n  }\n}\n'
    )
    backend = parse(source)[0].first("backend")
    assert backend.line == 4


def test_multiline_and_collection_arguments():
    source = '''
resource "aws_s3_bucket" "state" {
  bucket = "state"

  tags = {
    Purpose = "terraform-state"
    Team    = "platform"
  }

  lifecycle_rule = [
    "a",
    "b",
  ]
}
'''
    block = parse(source)[0]
    assert block.args["bucket"].literal == "state"
    assert block.args["tags"].kind == "collection"
    assert block.args["lifecycle_rule"].kind == "collection"


def test_unclosed_brace_raises():
    with pytest.raises(HCLSyntaxError):
        parse('terraform {\n  backend "s3" {\n    bucket = "x"\n')


@pytest.mark.parametrize(
    "raw,kind,literal",
    [
        ('"plain"', "string", "plain"),
        ('"${var.env}/state"', "interp", None),
        ("true", "bool", True),
        ("30", "number", 30),
        ("var.state_bucket", "ref", None),
        ("[1, 2]", "collection", None),
        ("<<EOT", "heredoc", None),
        ("", "unknown", None),
    ],
)
def test_value_kinds(raw, kind, literal):
    value = Value(raw, 1)
    assert value.kind == kind
    assert value.literal == literal


def test_value_is_true_accepts_quoted_true():
    assert Value("true", 1).is_true
    assert Value('"true"', 1).is_true
    assert not Value("false", 1).is_true
