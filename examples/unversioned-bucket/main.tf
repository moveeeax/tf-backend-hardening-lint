# The backend itself is fine. The bucket it points at is declared right here, with no
# versioning resource anywhere in the tree, so a truncated state push is final.
terraform {
  backend "s3" {
    bucket       = "acme-tfstate-eu"
    key          = "network/prod/terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

resource "aws_s3_bucket" "tfstate" {
  bucket = "acme-tfstate-eu"

  tags = {
    Purpose = "terraform-state"
  }
}
