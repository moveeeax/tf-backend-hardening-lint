# A commented-out backend and a backend inside a heredoc are not configuration. The
# linter strips both before parsing, so the only block it sees is the real one below.

# terraform {
#   backend "s3" {
#     bucket = "old-unencrypted-bucket"
#     key    = "terraform.tfstate"
#   }
# }

/*
terraform {
  backend "s3" {
    bucket = "also-not-real"
    key    = "terraform.tfstate"
  }
}
*/

terraform {
  backend "s3" {
    bucket       = "acme-terraform-state"
    key          = "docs/prod/terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_s3_object" "runbook" {
  bucket  = "acme-docs"
  key     = "runbooks/state.md"
  content = <<-EOT
    Example of what not to write:

    terraform {
      backend "s3" {
        bucket = "example-only"
        key    = "terraform.tfstate"
      }
    }
  EOT
}
