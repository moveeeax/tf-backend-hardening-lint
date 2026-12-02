# Deliberately empty: bucket, key and the hardening flags arrive from
# prod.s3.tfbackend at init time. Lint it with
#   --backend-config examples/partial/prod.s3.tfbackend
# and the linter can prove the settings. Without that file it says so instead of
# pretending the state is unencrypted.
terraform {
  backend "s3" {}
}

provider "aws" {
  region = "eu-central-1"
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/acme/app"
  retention_in_days = 30
}
