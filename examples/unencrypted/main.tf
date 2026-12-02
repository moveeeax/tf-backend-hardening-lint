# The backend everyone copies: it works, terraform init is happy, and the state object is
# written in the clear with no lock. Two findings, both high.
terraform {
  backend "s3" {
    bucket = "acme-terraform-state"
    key    = "services/api/terraform.tfstate"
    region = "eu-central-1"
  }
}

provider "aws" {
  region = "eu-central-1"
}

resource "aws_instance" "api" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.small"
}
