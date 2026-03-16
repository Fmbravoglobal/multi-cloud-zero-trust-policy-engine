output "aws_sns_topic_arn" {
  description = "ARN of the AWS SNS topic used for policy alerts"
  value       = aws_sns_topic.policy_alerts.arn
}

output "aws_dynamodb_table_name" {
  description = "Name of the DynamoDB table storing policy decisions"
  value       = aws_dynamodb_table.policy_decisions.name
}

output "gcp_bucket_name" {
  description = "Name of the GCP storage bucket used for policy artifacts"
  value       = google_storage_bucket.policy_artifacts.name
}

output "gcp_bigquery_dataset" {
  description = "BigQuery dataset storing policy evaluation logs"
  value       = google_bigquery_dataset.policy_logs.dataset_id
}

output "gcp_bigquery_table" {
  description = "BigQuery table storing access evaluation results"
  value       = google_bigquery_table.access_evaluations.table_id
}

output "azure_resource_group_name" {
  description = "Azure resource group for Zero Trust policy infrastructure"
  value       = azurerm_resource_group.policy_engine_rg.name
}

output "azure_storage_account_name" {
  description = "Azure storage account used for policy artifacts"
  value       = azurerm_storage_account.policy_artifacts.name
}

output "azure_log_analytics_workspace" {
  description = "Azure Log Analytics workspace for policy monitoring"
  value       = azurerm_log_analytics_workspace.policy_logs.name
}

output "project_name" {
  description = "Project name of the multi-cloud Zero Trust policy engine"
  value       = var.project_name
}