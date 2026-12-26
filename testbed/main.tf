# Intentional Terraform misconfigurations for SecForge IaC verification
resource "aws_security_group" "open_ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public_data" {
  bucket = "company-sensitive-backups"
  acl    = "public-read"
}

resource "aws_db_instance" "prod_db" {
  allocated_storage   = 20
  storage_encrypted   = false
  publicly_accessible = true
}
