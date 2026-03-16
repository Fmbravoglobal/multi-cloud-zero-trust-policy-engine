variable "aws_region" {
  description = "AWS region for AWS-side infrastructure"
  type        = string
  default     = "us-east-1"
}

variable "gcp_project_id" {
  description = "GCP project ID"
  type        = string
}

variable "gcp_region" {
  description = "GCP region"
  type        = string
  default     = "us-central1"
}

variable "azure_location" {
  description = "Azure region for Azure-side infrastructure"
  type        = string
  default     = "East US"
}

variable "project_name" {
  description = "Project name"
  type        = string
  default     = "multi-cloud-zero-trust-policy-engine"
}

variable "alert_email" {
  description = "Email address for SNS alerts"
  type        = string
  default     = "security-alerts@example.com"
}

variable "gcp_bucket_name" {
  description = "Cloud Storage bucket for GCP policy artifacts"
  type        = string
}