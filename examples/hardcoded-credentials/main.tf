# Fixture only: both values below are placeholders, not credentials.
terraform {
  backend "s3" {
    bucket       = "acme-terraform-state"
    key          = "legacy/prod/terraform.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
    access_key   = "AKIAEXAMPLEFIXTURE000"
    secret_key   = "placeholder-not-a-real-secret-value"
  }
}
