terraform {
  backend "s3" {
    bucket  = "acme-terraform-state"
    key     = "services/billing/terraform.tfstate"
    region  = "eu-central-1"
    encrypt = true
  }
}
