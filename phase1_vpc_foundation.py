import boto3
import os
import json
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

load_dotenv()
console = Console()

# ─── Config — adjust if you like, these are sensible defaults ───────────────
VPC_CIDR            = "10.0.0.0/16"
PUBLIC_SUBNET_CIDR  = "10.0.1.0/24"
PRIVATE_SUBNET_CIDR = "10.0.2.0/24"
AWS_REGION          = os.getenv("AWS_DEFAULT_REGION", "ap-southeast-2")
PROJECT_TAG         = "zero-trust-vpc"


def create_ec2_client():
    """Create a boto3 EC2 client — same pattern as the IAM client."""
    return boto3.client(
        "ec2",
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        region_name=AWS_REGION,
    )


def tag_resource(ec2, resource_id, name):
    """Tag a resource so it's easy to find and identify in the console."""
    ec2.create_tags(
        Resources=[resource_id],
        Tags=[
            {"Key": "Name", "Value": name},
            {"Key": "Project", "Value": PROJECT_TAG},
        ],
    )


def create_vpc(ec2):
    """
    Create the VPC — this is the overall private network container.
    Everything else in this project lives inside this one VPC.
    """
    console.print("\n[bold]Step 1 — Creating VPC[/bold]")

    response = ec2.create_vpc(CidrBlock=VPC_CIDR)
    vpc_id = response["Vpc"]["VpcId"]

    # Wait until AWS confirms the VPC is fully available
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id])

    tag_resource(ec2, vpc_id, "zero-trust-vpc")

    # Enable DNS support — needed for VPC endpoints in Phase 2
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    console.print(f"  [green]✓[/green] VPC created: [bold]{vpc_id}[/bold] ({VPC_CIDR})")
    return vpc_id


def create_subnets(ec2, vpc_id):
    """
    Create one public subnet (for the NAT gateway only) and
    one private subnet (where all real resources will live).
    """
    console.print("\n[bold]Step 2 — Creating subnets[/bold]")

    # Get available AZs in this region so we place subnets correctly
    azs = ec2.describe_availability_zones()["AvailabilityZones"]
    az_name = azs[0]["ZoneName"]

    # Public subnet
    public = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=PUBLIC_SUBNET_CIDR,
        AvailabilityZone=az_name,
    )
    public_subnet_id = public["Subnet"]["SubnetId"]
    tag_resource(ec2, public_subnet_id, "public-subnet")

    # Auto-assign public IPs to anything launched here (only the NAT gateway should ever be here)
    ec2.modify_subnet_attribute(
        SubnetId=public_subnet_id,
        MapPublicIpOnLaunch={"Value": True},
    )

    console.print(f"  [green]✓[/green] Public subnet created: [bold]{public_subnet_id}[/bold] ({PUBLIC_SUBNET_CIDR})")

    # Private subnet
    private = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock=PRIVATE_SUBNET_CIDR,
        AvailabilityZone=az_name,
    )
    private_subnet_id = private["Subnet"]["SubnetId"]
    tag_resource(ec2, private_subnet_id, "private-subnet")

    console.print(f"  [green]✓[/green] Private subnet created: [bold]{private_subnet_id}[/bold] ({PRIVATE_SUBNET_CIDR})")

    return public_subnet_id, private_subnet_id


def create_internet_gateway(ec2, vpc_id):
    """
    Create an Internet Gateway — this is what lets the PUBLIC subnet
    reach the internet. The private subnet will never be attached to this directly.
    """
    console.print("\n[bold]Step 3 — Creating Internet Gateway[/bold]")

    igw = ec2.create_internet_gateway()
    igw_id = igw["InternetGateway"]["InternetGatewayId"]
    tag_resource(ec2, igw_id, "zero-trust-igw")

    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    console.print(f"  [green]✓[/green] Internet Gateway created and attached: [bold]{igw_id}[/bold]")
    return igw_id


def create_public_route_table(ec2, vpc_id, igw_id, public_subnet_id):
    """
    Create a route table for the public subnet that sends 0.0.0.0/0
    traffic to the Internet Gateway. This is ONLY attached to the public subnet.
    """
    console.print("\n[bold]Step 4 — Creating public route table[/bold]")

    rt = ec2.create_route_table(VpcId=vpc_id)
    rt_id = rt["RouteTable"]["RouteTableId"]
    tag_resource(ec2, rt_id, "public-route-table")

    ec2.create_route(
        RouteTableId=rt_id,
        DestinationCidrBlock="0.0.0.0/0",
        GatewayId=igw_id,
    )

    ec2.associate_route_table(RouteTableId=rt_id, SubnetId=public_subnet_id)

    console.print(f"  [green]✓[/green] Public route table created: [bold]{rt_id}[/bold]")
    console.print("  [dim]Routes 0.0.0.0/0 → Internet Gateway (public subnet only)[/dim]")
    return rt_id


def create_private_route_table(ec2, vpc_id, private_subnet_id):
    """
    Create a route table for the private subnet with NO route to the internet.
    This is the core of zero trust — the private subnet cannot reach the
    internet at all until we deliberately add a NAT gateway route in a later step.
    """
    console.print("\n[bold]Step 5 — Creating private route table (no internet route)[/bold]")

    rt = ec2.create_route_table(VpcId=vpc_id)
    rt_id = rt["RouteTable"]["RouteTableId"]
    tag_resource(ec2, rt_id, "private-route-table")

    ec2.associate_route_table(RouteTableId=rt_id, SubnetId=private_subnet_id)

    console.print(f"  [green]✓[/green] Private route table created: [bold]{rt_id}[/bold]")
    console.print("  [yellow]No internet route added — this subnet is fully isolated for now[/yellow]")
    return rt_id


def save_resource_ids(resources):
    """
    Save all created resource IDs to a JSON file.
    Phase 2, 3, and 4 will read this file so we don't have to
    hardcode IDs or look them up again.
    """
    with open("vpc_resources.json", "w") as f:
        json.dump(resources, f, indent=2)
    console.print(f"\n[dim]Resource IDs saved to vpc_resources.json[/dim]")


def print_summary(resources):
    console.print("\n")
    console.rule("[bold]Phase 1 Complete[/bold]")

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Resource")
    table.add_column("ID")

    for key, value in resources.items():
        table.add_row(key.replace("_", " ").title(), value)

    console.print(table)

    console.print(
        "\n[bold]What you just built:[/bold]\n"
        "  • A VPC — your own private network in AWS\n"
        "  • A public subnet — internet-facing, but nothing lives here yet\n"
        "  • A private subnet — fully isolated, no internet route\n"
        "  • An Internet Gateway — attached to the VPC, used only by the public subnet\n"
        "  • Two separate route tables — enforcing the public/private split\n\n"
        "[bold]Zero-trust principle demonstrated:[/bold]\n"
        "  The private subnet currently has ZERO internet access. Nothing\n"
        "  placed there can reach or be reached by the internet — by design,\n"
        "  not by a firewall rule that could be misconfigured.\n"
    )


def main():
    console.print(Panel(
        "[bold cyan]Zero-Trust VPC — Phase 1: Foundation[/bold cyan]\n"
        "[dim]Creating VPC, public/private subnets, and route tables[/dim]",
        expand=False,
    ))

    ec2 = create_ec2_client()

    vpc_id = create_vpc(ec2)
    public_subnet_id, private_subnet_id = create_subnets(ec2, vpc_id)
    igw_id = create_internet_gateway(ec2, vpc_id)
    public_rt_id = create_public_route_table(ec2, vpc_id, igw_id, public_subnet_id)
    private_rt_id = create_private_route_table(ec2, vpc_id, private_subnet_id)

    resources = {
        "vpc_id": vpc_id,
        "public_subnet_id": public_subnet_id,
        "private_subnet_id": private_subnet_id,
        "internet_gateway_id": igw_id,
        "public_route_table_id": public_rt_id,
        "private_route_table_id": private_rt_id,
        "region": AWS_REGION,
    }

    save_resource_ids(resources)
    print_summary(resources)


if __name__ == "__main__":
    main()
