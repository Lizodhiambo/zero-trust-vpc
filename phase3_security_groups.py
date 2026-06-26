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
    if not os.path.exists(RESOURCES_FILE):
        console.print(f"[red]✗ {RESOURCES_FILE} not found - run earlier phases first.[/red]")
        raise SystemExit(1)
    with open(RESOURCES_FILE) as f:
        return json.load(f)


def tag_resource(ec2, resource_id, name):
    ec2.create_tags(
        Resources=[resource_id],
        Tags=[{"Key": "Name", "Value": name}, {"Key": "Project", "Value": "zero-trust-vpc"}],
    )


# ─────────────────────────────────────────────────────────────────────────────
# THE ZERO-TRUST TIER MODEL
#
#   Internet → [Web tier]  → [App tier]  → [Database tier]
#
# Each tier only accepts traffic from the tier immediately before it.
# Nothing is allowed to skip a tier. Nothing uses 0.0.0.0/0 except the
# web tier's HTTPS port, which genuinely needs to be public.
# ─────────────────────────────────────────────────────────────────────────────

def create_web_tier_sg(ec2, vpc_id):
    """
    Web tier - the only tier allowed to accept traffic from the public internet,
    and only on port 443 (HTTPS). No SSH, no HTTP, no other ports.
    """
    console.print("\n[bold]Creating Web tier security group[/bold]")

    sg = ec2.create_security_group(
        GroupName="web-tier-sg",
        Description="Web tier - accepts HTTPS from internet only",
        VpcId=vpc_id,
    )
    sg_id = sg["GroupId"]
    tag_resource(ec2, sg_id, "web-tier-sg")

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Public HTTPS access"}],
        }],
    )

    console.print(f"  [green]✓[/green] Web tier SG created: [bold]{sg_id}[/bold]")
    console.print("  [dim]Allows: 443 (HTTPS) from 0.0.0.0/0 - this is the only public-facing rule in the whole project[/dim]")
    return sg_id


def create_app_tier_sg(ec2, vpc_id, web_sg_id):
    """
    App tier - only accepts traffic from the web tier's security group.
    This is the key zero-trust move: instead of allowing an IP range,
    we allow a SECURITY GROUP. AWS automatically tracks which instances
    belong to web-tier-sg and only lets THEM through, even if their IPs change.
    """
    console.print("\n[bold]Creating App tier security group[/bold]")

    sg = ec2.create_security_group(
        GroupName="app-tier-sg",
        Description="App tier - accepts traffic from web tier only",
        VpcId=vpc_id,
    )
    sg_id = sg["GroupId"]
    tag_resource(ec2, sg_id, "app-tier-sg")

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 8080,
            "ToPort": 8080,
            "UserIdGroupPairs": [{
                "GroupId": web_sg_id,
                "Description": "Only allow traffic from web tier",
            }],
        }],
    )

    console.print(f"  [green]✓[/green] App tier SG created: [bold]{sg_id}[/bold]")
    console.print(f"  [dim]Allows: 8080 only from web-tier-sg ({web_sg_id}) - not from any IP range[/dim]")
    return sg_id


def create_database_tier_sg(ec2, vpc_id, app_sg_id):
    """
    Database tier - only accepts traffic from the app tier's security group,
    on the database port. Nothing else can reach the database, including
    the web tier directly - every connection must go through the app tier.
    """
    console.print("\n[bold]Creating Database tier security group[/bold]")

    sg = ec2.create_security_group(
        GroupName="database-tier-sg",
        Description="Database tier - accepts traffic from app tier only",
        VpcId=vpc_id,
    )
    sg_id = sg["GroupId"]
    tag_resource(ec2, sg_id, "database-tier-sg")

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 5432,  # PostgreSQL - change to 3306 for MySQL
            "ToPort": 5432,
            "UserIdGroupPairs": [{
                "GroupId": app_sg_id,
                "Description": "Only allow traffic from app tier",
            }],
        }],
    )

    console.print(f"  [green]✓[/green] Database tier SG created: [bold]{sg_id}[/bold]")
    console.print(f"  [dim]Allows: 5432 (PostgreSQL) only from app-tier-sg ({app_sg_id}) - web tier CANNOT reach this[/dim]")
    return sg_id


def verify_no_wildcards(ec2, sg_ids):
    """
    Self-check - scan all three security groups we just created and confirm
    none of them (except the web tier's 443 rule) allow 0.0.0.0/0.
    This is exactly the kind of automated check Phase 4 will build on.
    """
    console.print("\n[bold]Verification - checking for unintended wildcard rules[/bold]")

    response = ec2.describe_security_groups(GroupIds=sg_ids)
    issues_found = False

    for sg in response["SecurityGroups"]:
        name = sg["GroupName"]
        for rule in sg["IpPermissions"]:
            for ip_range in rule.get("IpRanges", []):
                if ip_range["CidrIp"] == "0.0.0.0/0":
                    port = rule.get("FromPort", "all")
                    if name == "web-tier-sg" and port == 443:
                        console.print(f"  [green]✓[/green] {name}: 0.0.0.0/0 on port 443 - expected, this is the public entry point")
                    else:
                        console.print(f"  [red]✗ UNEXPECTED[/red] {name}: 0.0.0.0/0 on port {port}")
                        issues_found = True

    if not issues_found:
        console.print("  [bold green]No unintended public access found - zero trust intact[/bold green]")


def print_summary(sg_ids):
    console.print("\n")
    console.rule("[bold]Phase 3 Complete[/bold]")

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Tier")
    table.add_column("Security Group ID")
    table.add_column("Allows traffic from")

    table.add_row("Web", sg_ids["web"], "Internet (port 443 only)")
    table.add_row("App", sg_ids["app"], "Web tier SG only (port 8080)")
    table.add_row("Database", sg_ids["database"], "App tier SG only (port 5432)")

    console.print(table)

    console.print(
        "\n[bold]The zero-trust chain you just built:[/bold]\n"
        "  Internet → Web tier → App tier → Database tier\n\n"
        "  Each arrow represents the ONLY path traffic can take. The database\n"
        "  tier has never heard of the internet - it only knows about the app\n"
        "  tier's security group ID. Even if someone compromised the web tier,\n"
        "  they still could not directly reach the database - they would have\n"
        "  to also compromise the app tier first.\n\n"
        "[bold]Why security-group-to-security-group rules matter:[/bold]\n"
        "  We never used an IP range to allow internal traffic. Instead we\n"
        "  referenced the SECURITY GROUP ID. This means even if app tier\n"
        "  instances are replaced, scaled, or get new IPs, the rule still\n"
        "  works automatically - no manual updates needed.\n"
    )


def main():
    console.print(Panel(
        "[bold cyan]Zero-Trust VPC - Phase 3: Strict Security Groups[/bold cyan]\n"
        "[dim]Building the web → app → database tier chain[/dim]",
        expand=False,
    ))

    ec2 = create_ec2_client()
    resources = load_resources()
    vpc_id = resources["vpc_id"]

    web_sg_id = create_web_tier_sg(ec2, vpc_id)
    app_sg_id = create_app_tier_sg(ec2, vpc_id, web_sg_id)
    db_sg_id = create_database_tier_sg(ec2, vpc_id, app_sg_id)

    sg_ids = {"web": web_sg_id, "app": app_sg_id, "database": db_sg_id}

    verify_no_wildcards(ec2, [web_sg_id, app_sg_id, db_sg_id])

    resources["security_groups"] = sg_ids
    with open(RESOURCES_FILE, "w") as f:
        json.dump(resources, f, indent=2)

    print_summary(sg_ids)


if __name__ == "__main__":
    main()
