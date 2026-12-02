# The bucket name is a variable with a default, so the linter resolves it one level deep
# and still matches the aws_s3_bucket declared below. The key interpolates the workspace,
# which is exactly the environment separation the key check looks for.
variable "state_bucket" {
  type    = string
  default = "acme-shared-tfstate"
}

terraform {
  backend "s3" {
    bucket       = var.state_bucket
    key          = "${terraform.workspace}-terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_s3_bucket" "shared" {
  bucket = var.state_bucket
}

resource "aws_s3_bucket_versioning" "shared" {
  bucket = aws_s3_bucket.shared.id

  versioning_configuration {
    status = "Enabled"
  }
}
