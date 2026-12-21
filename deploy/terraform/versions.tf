terraform {
  required_version = ">= 1.10.0"

  backend "s3" {
    key = "state/deploy/terraform.tfstate"
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.9"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "mcp-oauth21-security-gateway"
      Environment = var.environment
      ManagedBy   = "terraform"
      CostCenter  = "portfolio-lab"
    }
  }
}
