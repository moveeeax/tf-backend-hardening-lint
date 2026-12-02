terraform {
  backend "s3" {
    bucket = "never-closed"
    key    = "terraform.tfstate"
