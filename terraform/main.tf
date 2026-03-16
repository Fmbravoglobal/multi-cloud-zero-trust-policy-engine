terraform {
  required_version = ">= 1.4.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }

    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }

    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

provider "azurerm" {
  features {}
}

#
# AWS components
#

resource "aws_sns_topic" "policy_alerts" {
  name = "${var.project_name}-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.policy_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_dynamodb_table" "policy_decisions" {
  name         = "${var.project_name}-decisions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  tags = {
    Name    = "${var.project_name}-decisions"
    Project = var.project_name
  }
}

#
# GCP components
#

resource "google_project_service" "required_services" {
  for_each = toset([
    "storage.googleapis.com",
    "logging.googleapis.com",
    "bigquery.googleapis.com"
  ])

  service            = each.value
  disable_on_destroy = false
}

resource "google_storage_bucket" "policy_artifacts" {
  name                        = var.gcp_bucket_name
  location                    = var.gcp_region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true

  versioning {
    enabled = true
  }

  depends_on = [google_project_service.required_services]
}

resource "google_bigquery_dataset" "policy_logs" {
  dataset_id                 = "policy_engine_logs"
  location                   = var.gcp_region
  delete_contents_on_destroy = true
}

resource "google_bigquery_table" "access_evaluations" {
  dataset_id = google_bigquery_dataset.policy_logs.dataset_id
  table_id   = "access_evaluations"

  deletion_protection = false

  schema = jsonencode([
    { name = "request_id", type = "STRING", mode = "NULLABLE" },
    { name = "user_id", type = "STRING", mode = "NULLABLE" },
    { name = "cloud_provider", type = "STRING", mode = "NULLABLE" },
    { name = "resource", type = "STRING", mode = "NULLABLE" },
    { name = "action", type = "STRING", mode = "NULLABLE" },
    { name = "decision", type = "STRING", mode = "NULLABLE" },
    { name = "risk_score", type = "INTEGER", mode = "NULLABLE" }
  ])
}

#
# Azure components
#

resource "azurerm_resource_group" "policy_engine_rg" {
  name     = "${var.project_name}-rg"
  location = var.azure_location
}

resource "azurerm_storage_account" "policy_artifacts" {
  name                     = "mcztpolicyartifacts01"
  resource_group_name      = azurerm_resource_group.policy_engine_rg.name
  location                 = azurerm_resource_group.policy_engine_rg.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"

  allow_nested_items_to_be_public = false

  tags = {
    Project = var.project_name
  }
}

resource "azurerm_log_analytics_workspace" "policy_logs" {
  name                = "${var.project_name}-law"
  location            = azurerm_resource_group.policy_engine_rg.location
  resource_group_name = azurerm_resource_group.policy_engine_rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 30

  tags = {
    Project = var.project_name
  }
}