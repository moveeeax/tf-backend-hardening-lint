provider "aws" {
  region = "eu-central-1"
}

resource "aws_sqs_queue" "events" {
  name = "events"
}

resource "aws_sns_topic" "alerts" {
  name = "alerts"
}
