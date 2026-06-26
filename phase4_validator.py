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

SEVERITY_COLOUR = {
    "CRITICAL": "bold red",
    "HIGH":     "bold yellow",
    "MEDIUM":   "bold cyan",
}

findings = []


def add_finding(severity, category, resource, issue, recommendation):
    findings.append({
        "severity":       severity,
        "category":       category,
        "resource":       resource,
        "issue":          issue,
        "recommendation": recommendation,
    })
    colour = SEVERITY_COLOUR.get(severity, "white")
    console.print(f"  [{colour}][{severity}][/{colour}] {resource} — {issue}")


def create_ec2_client():
    return boto3.client(
        "ec2",
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        region_name=AWS_REGION,
    )


def load_resources():
    if not os.path.exists(RESOURCES_FILE):
        console.print(f"[red]✗ {RESOURCES_FILE} not found — run earlier phases first.[/red]")
        raise SystemExit(1)
    with open(RESOURCES_FILE) as f:
        return json.load(f)


# ─── Check 1: Security groups with unintended wildcard access ───────────────

def check_security_group_wildcards(ec2, vpc_id):
    """
    Scan every security group in this VPC for 0.0.0.0/0 rules.
    Only the web tier's port 443 rule should ever have this — anything
    else is a violation of the zero-trust principle.
    """
    console.print("\n[bold]Check 1 — Security groups with public (0.0.0.0/0) access[/bold]")

    response = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )

    for sg in response["SecurityGroups"]:
        name = sg["GroupName"]

        for rule in sg["IpPermissions"]:
            port = rule.get("FromPort", "all")

            for ip_range in rule.get("IpRanges", []):
                if ip_range["CidrIp"] == "0.0.0.0/0":
                    if name == "web-tier-sg" and port == 443:
                        continue  # expected — this is the public entry point
                    add_finding(
                        "CRITICAL", "Public Security Group Rule", name,
                        f"Allows 0.0.0.0/0 on port {port} — open to the entire internet",
                        "Restrict to a specific security group or narrow IP range",
                    )


# ─── Check 2: Private subnet has no internet route ──────────────────────────

def check_private_subnet_isolation(ec2, resources):
    """
    Verify the private subnet's route table still has no route to an
    Internet Gateway or NAT Gateway. This is the core zero-trust guarantee
    from Phase 1 — confirm it hasn't drifted.
    """
    console.print("\n[bold]Check 2 — Private subnet internet isolation[/bold]")

    private_rt_id = resources["private_route_table_id"]

    response = ec2.describe_route_tables(RouteTableIds=[private_rt_id])
    routes = response["RouteTables"][0]["Routes"]

    for route in routes:
        destination = route.get("DestinationCidrBlock", "")
        has_igw = "GatewayId" in route and route["GatewayId"].startswith("igw-")
        has_nat = "NatGatewayId" in route

        if destination == "0.0.0.0/0" and (has_igw or has_nat):
            add_finding(
                "CRITICAL", "Private Subnet Breach", private_rt_id,
                "Private route table now has a route to the internet",
                "Remove this route — the private subnet should never reach the internet directly",
            )

    if not findings or all(f["resource"] != private_rt_id for f in findings):
        console.print("  [green]✓[/green] Private subnet remains fully isolated — no internet route found")


# ─── Check 3: VPC endpoints still exist ──────────────────────────────────────

def check_vpc_endpoints_exist(ec2, vpc_id):
    """
    Verify the S3 and DynamoDB gateway endpoints from Phase 2 are still
    in place. If they were deleted, traffic would have to fall back to
    routing through the internet, breaking zero trust.
    """
    console.print("\n[bold]Check 3 — VPC endpoints still active[/bold]")

    response = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )

    services_found = set()
    for endpoint in response["VpcEndpoints"]:
        service = endpoint["ServiceName"].split(".")[-1]
        services_found.add(service)

    expected = {"s3", "dynamodb"}
    missing = expected - services_found

    for service in missing:
        add_finding(
            "MEDIUM", "Missing VPC Endpoint", service.upper(),
            f"No gateway endpoint found for {service} — traffic may route through the internet",
            f"Re-create the {service} gateway endpoint from Phase 2",
        )

    if not missing:
        console.print("  [green]✓[/green] All expected VPC endpoints (S3, DynamoDB) are present")


# ─── Check 4: No EC2 instances in the public subnet ──────────────────────────

def check_no_instances_in_public_subnet(ec2, resources):
    """
    The public subnet should only ever contain network infrastructure
    (like a NAT gateway), never actual compute resources. If an EC2
    instance is found there, it's directly exposed to the internet.
    """
    console.print("\n[bold]Check 4 — No compute resources in public subnet[/bold]")

    public_subnet_id = resources["public_subnet_id"]

    response = ec2.describe_instances(
        Filters=[{"Name": "subnet-id", "Values": [public_subnet_id]}]
    )

    instance_count = 0
    for reservation in response["Reservations"]:
        for instance in reservation["Instances"]:
            if instance["State"]["Name"] != "terminated":
                instance_count += 1
                add_finding(
                    "HIGH", "Instance in Public Subnet", instance["InstanceId"],
                    "EC2 instance is running in the public subnet — directly internet-facing",
                    "Move this instance to the private subnet and access it via the app tier instead",
                )

    if instance_count == 0:
        console.print("  [green]✓[/green] No EC2 instances found in the public subnet")


# ─── Check 5: Database tier rule does not allow web tier directly ───────────

def check_database_tier_isolation(ec2, resources):
    """
    Confirm the database tier security group only allows traffic from
    the app tier — not directly from the web tier. If the web tier could
    reach the database, the app tier would be pointless as a security boundary.
    """
    console.print("\n[bold]Check 5 — Database tier cannot be reached directly by web tier[/bold]")

    sg_ids = resources.get("security_groups", {})
    if not sg_ids:
        console.print("  [yellow]⚠ No security group data found — run Phase 3 first[/yellow]")
        return

    web_sg_id = sg_ids["web"]
    db_sg_id = sg_ids["database"]

    response = ec2.describe_security_groups(GroupIds=[db_sg_id])
    db_sg = response["SecurityGroups"][0]

    violation_found = False
    for rule in db_sg["IpPermissions"]:
        for group_pair in rule.get("UserIdGroupPairs", []):
            if group_pair["GroupId"] == web_sg_id:
                violation_found = True
                add_finding(
                    "CRITICAL", "Tier Skip Violation", "database-tier-sg",
                    "Database tier allows direct traffic from web tier, bypassing the app tier",
                    "Remove this rule — only the app tier should ever reach the database",
                )

    if not violation_found:
        console.print("  [green]✓[/green] Database tier correctly isolated from web tier — app tier boundary intact")


# ─── Summary ──────────────────────────────────────────────────────────────────

def print_summary():
    console.print("\n")
    console.rule("[bold]Zero-Trust Validation Complete[/bold]")

    if not findings:
        console.print("\n[bold green]✓ No violations found — zero-trust architecture is intact![/bold green]\n")
        return

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    console.print(
        f"\n  [bold red]CRITICAL: {counts['CRITICAL']}[/bold red]   "
        f"[bold yellow]HIGH: {counts['HIGH']}[/bold yellow]   "
        f"[bold cyan]MEDIUM: {counts['MEDIUM']}[/bold cyan]\n"
    )

    table = Table(show_header=True, header_style="bold cyan", show_lines=True)
    table.add_column("Severity", width=10)
    table.add_column("Category", width=22)
    table.add_column("Resource", width=22)
    table.add_column("Issue", width=42)
    table.add_column("Recommendation", width=42)

    for f in findings:
        colour = SEVERITY_COLOUR.get(f["severity"], "white")
        table.add_row(
            f"[{colour}]{f['severity']}[/{colour}]",
            f["category"],
            f["resource"],
            f["issue"],
            f["recommendation"],
        )

    console.print(table)

    out_file = "vpc_validation_findings.json"
    with open(out_file, "w") as fp:
        json.dump(findings, fp, indent=2, default=str)
    console.print(f"\n[dim]Findings saved to {out_file}[/dim]\n")


def main():
    console.print(Panel(
        "[bold cyan]Zero-Trust VPC — Phase 4: Validator[/bold cyan]\n"
        "[dim]Checks: SG wildcards · Subnet isolation · Endpoints · Instance placement · Tier skipping[/dim]",
        expand=False,
    ))

    ec2 = create_ec2_client()
    resources = load_resources()
    vpc_id = resources["vpc_id"]

    check_security_group_wildcards(ec2, vpc_id)
    check_private_subnet_isolation(ec2, resources)
    check_vpc_endpoints_exist(ec2, vpc_id)
    check_no_instances_in_public_subnet(ec2, resources)
    check_database_tier_isolation(ec2, resources)

    print_summary()


if __name__ == "__main__":
    main()
