# tf-backend-hardening-lint
Lints Terraform backend and state configuration for the settings that decide whether a lost state file is a five-minute restore or a rebuild. Pure HCL text parsing: no terraform init, no credentials, no network.
