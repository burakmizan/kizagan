import asyncio
from rich.console import Console
from urllib.parse import urlparse
from core.requester import Requester

console = Console()

class CloudBucketScanner:
    """
    Cloud Storage Discovery (AWS S3, GCP Storage, Azure Blob).
    """
    def __init__(self, requester: Requester):
        self.requester = requester
        self.vulns = []
        self.suffixes = ["backup", "data", "images", "assets", "dev", "test", "public", "private", "logs", "db"]
        
    async def run(self, url: str):
        console.print(f"[cyan]☁️ [Phase 7.5] Cloud Bucket Discovery...[/cyan]")
        
        # Extract keywords from domain
        parsed = urlparse(url)
        domain_parts = parsed.netloc.split(".")
        
        # Avoid 'www', 'com', 'org', 'net'
        keywords = [p for p in domain_parts if p not in ['www', 'com', 'org', 'net', 'co', 'io']]
        
        if not keywords: return []
        
        keyword = keywords[0] # Primary domain name (e.g., 'tamtahsilat')
        
        # Generate variations
        bucket_names = [keyword]
        for s in self.suffixes:
            bucket_names.append(f"{keyword}-{s}")
            bucket_names.append(f"{keyword}{s}")
            bucket_names.append(f"{keyword}_{s}")
            
        # Limit to reasonable amount to avoid long scans
        # 3 platforms * ~30 names = ~90 requests. OK.
        
        aws_base = ".s3.amazonaws.com"
        gcp_base = "storage.googleapis.com/" # /bucket
        azure_base = ".blob.core.windows.net"
        
        async def check_bucket(name):
             # AWS
             aws_url = f"http://{name}{aws_base}"
             res_aws = await self.requester.check_connection(aws_url)
             if res_aws.get("alive") and res_aws.get("status") in [200, 403]:
                  return f"AWS S3 Bucket Found: {name} (Status: {res_aws.get('status')})"
             
             # GCP (URL structure is domain/bucket)
             gcp_url = f"https://storage.googleapis.com/{name}"
             res_gcp = await self.requester.check_connection(gcp_url)
             if res_gcp.get("alive") and res_gcp.get("status") in [200, 403]:
                  return f"GCP Storage Found: {name} (Status: {res_gcp.get('status')})"

             # Azure
             azure_url = f"http://{name}{azure_base}"
             res_az = await self.requester.check_connection(azure_url)
             if res_az.get("alive") and res_az.get("status") in [200, 403]:
                  return f"Azure Blob Found: {name} (Status: {res_az.get('status')})"

             return None

        # Gather
        tasks = [check_bucket(b) for b in bucket_names]
        results = await asyncio.gather(*tasks)
        
        for r in results:
             if r:
                  console.print(f"   [bold red]FOUND CLOUD BUCKET:[/bold red] {r}")
                  self.vulns.append(f"Public Cloud Bucket: {r}")
                  
        if not self.vulns:
             console.print("   [dim]No public cloud buckets found.[/dim]")
             
        return self.vulns
