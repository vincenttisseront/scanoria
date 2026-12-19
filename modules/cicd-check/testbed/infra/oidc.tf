# Banc d'essai Scanoria (cicd-check) : jamais appliqué.
resource "aws_iam_role" "deploiement" {
  name = "exemple-deploiement"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/gitlab.exemple.test" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = { "gitlab.exemple.test:aud" = "https://gitlab.exemple.test" } }
    }]
  })
}

data "aws_iam_policy_document" "lecture" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:exemple/site:*"]
    }
  }
}

resource "google_iam_workload_identity_pool_provider" "forge" {
  workload_identity_pool_id          = "exemple"
  workload_identity_pool_provider_id = "forge"
  attribute_mapping = { "google.subject" = "assertion.sub" }
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
