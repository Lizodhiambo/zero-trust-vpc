import boto3
import os
import json
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

load_dotenv()
console = Console()

AWS_REGION = os.getenv("AWS_DEFAULT_REGION", "ap-southeast-2")
RESOURCES_FILE = "vpc_resources.json"


def create_ec2_client():
    return boto3.client(
        "ec2",
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        region_name=AWS_REGION,
    )


def load_resources():
    """Load the VPC, subnet, and route table IDs saved by Phase 1."""
    if not os.path.exists(RESOURCES_FILE):
        console.print(f"[red]✗ {RESOURCES_FILE} not found — run phase1_vpc_foundation.py first.[/red]")
        raise SystemExit(1)
    with open(RESOURCES_FILE) as f:
        return json.load(f)


def tag_resource(ec2, resource_id, name):
    ec2.create_tags(
        Resources=[resource_id],
        Tags=[{"Key": "Name", "Value": name}, {"Key": "Project", "Value": "zero-trust-vpc"}],
    )


def create_gateway_endpoint(ec2, vpc_id, route_table_ids, service_name, label):
    """
    Create a Gateway endpoint (used for S3 and DynamoDB).
    These are completely FREE and work by adding a route directly in
    the route table — no extra networking component needed, no internet involved.
    """
    console.print(f"\n[bold]Creating gateway endpoint — {label}[/bold]")

    full_service_name = f"com.amazonaws.{AWS_REGION}.{service_name}"

    response = ec2.create_vpc_endpoint(
        VpcId=vpc_id,
        ServiceName=full_service_name,
        VpcEndpointType="Gateway",
        RouteTableIds=route_table_ids,
    )
    endpoint_id = response["VpcEndpoint"]["VpcEndpointId"]
    tag_resource(ec2, endpoint_id, f"{label}-endpoint")

    console.print(f"  [green]✓[/green] {label} endpoint created: [bold]{endpoint_id}[/bold]")
    console.print(f"  [dim]Private subnet can now reach {label} without using the internet[/dim]")
    return endpoint_id


def print_summary(endpoints):
    console.print("\n")
    console.rule("[bold]Phase 2 Complete[/bold]")

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Endpoint")
    table.add_column("ID")
    table.add_column("Type")
    table.add_column("Cost")

    for label, data in endpoints.items():
        table.add_row(label, data["id"], data["type"], "Free")

    console.print(table)

    console.print(
        "\n[bold]What you just built:[/bold]\n"
        "  • S3 gateway endpoint — private route directly to S3\n"
        "  • DynamoDB gateway endpoint — private route directly to DynamoDB\n\n"
        "[bold]Zero-trust principle demonstrated:[/bold]\n"
        "  Your private subnet can now talk to S3 and DynamoDB without\n"
        "  ever routing through the Internet Gateway. Even if an attacker\n"
        "  somehow controlled the NAT gateway, this traffic would never pass through it.\n"
        "  Both endpoints used here are gateway endpoints — completely free,\n"
        "  no hourly charges, no data processing fees.\n"
    )


def main():
    console.print(Panel(
        "[bold cyan]Zero-Trust VPC — Phase 2: Private Endpoints[/bold cyan]\n"
        "[dim]Creating free S3 and DynamoDB gateway endpoints — no internet required[/dim]",
        expand=False,
    ))

    ec2 = create_ec2_client()
    resources = load_resources()

    vpc_id = resources["vpc_id"]
    private_rt_id = resources["private_route_table_id"]

    endpoints = {}

    s3_id = create_gateway_endpoint(ec2, vpc_id, [private_rt_id], "s3", "S3")
    endpoints["S3"] = {"id": s3_id, "type": "Gateway"}

    dynamo_id = create_gateway_endpoint(ec2, vpc_id, [private_rt_id], "dynamodb", "DynamoDB")
    endpoints["DynamoDB"] = {"id": dynamo_id, "type": "Gateway"}

    # Save endpoint IDs for later phases
    resources["endpoints"] = endpoints
    with open(RESOURCES_FILE, "w") as f:
        json.dump(resources, f, indent=2)

    print_summary(endpoints)


if __name__ == "__main__":
    main()
