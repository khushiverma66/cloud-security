// src/app.js
import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import fs from "fs/promises";
import { DynamoDBClient, PutItemCommand } from "@aws-sdk/client-dynamodb";

console.log("Starting backend server...");
dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

const ddb = new DynamoDBClient({ region: process.env.AWS_REGION });
const DDB_TABLE = process.env.DYNAMODB_TABLE;

app.use(cors());
app.use(express.json());

// safety logs
process.on("uncaughtException", (err) => {
  console.error("UNCAUGHT EXCEPTION:", err && err.stack ? err.stack : err);
  process.exit(1);
});
process.on("unhandledRejection", (reason) => {
  console.error("UNHANDLED REJECTION:", reason);
});

// health check
app.get("/", (req, res) => {
  res.send("Backend server running. Try /instances, /buckets, /cis-results");
});

/**
 * GET /instances
 * Lists EC2 instances across all regions
 */
app.get("/instances", async (req, res) => {
  try {
    const { EC2Client, DescribeInstancesCommand, DescribeRegionsCommand } = await import("@aws-sdk/client-ec2");

    // fetch all regions
    const ec2Global = new EC2Client({ region: process.env.AWS_REGION || "us-east-1" });
    const regionsResp = await ec2Global.send(new DescribeRegionsCommand({}));
    const regions = regionsResp.Regions.map(r => r.RegionName);

    const allInstances = [];

    for (const region of regions) {
      const ec2 = new EC2Client({ region });
      const data = await ec2.send(new DescribeInstancesCommand({}));
      (data.Reservations || []).forEach((r) => {
        (r.Instances || []).forEach((i) => {
          allInstances.push({
            id: i.InstanceId,
            type: i.InstanceType,
            state: i.State?.Name,
            publicIp: i.PublicIpAddress || "N/A",
            region,
          });
        });
      });
    }

    res.json({ ok: true, count: allInstances.length, instances: allInstances });
  } catch (err) {
    console.error("instances error:", err);
    res.status(500).json({ ok: false, error: err.message || String(err) });
  }
});

/**
 * GET /buckets
 * Lists S3 buckets with region, encryption, and public access
 */
app.get("/buckets", async (req, res) => {
  try {
    const {
      S3Client,
      ListBucketsCommand,
      GetBucketLocationCommand,
      GetBucketEncryptionCommand,
      GetBucketPolicyStatusCommand,
      GetBucketAclCommand,
    } = await import("@aws-sdk/client-s3");

    const s3 = new S3Client({});
    const list = await s3.send(new ListBucketsCommand({}));
    const results = [];

    for (const b of list.Buckets || []) {
      const name = b.Name;
      let region = "unknown";
      try {
        const loc = await s3.send(new GetBucketLocationCommand({ Bucket: name }));
        region = loc?.LocationConstraint || "us-east-1";
      } catch {}

      let encrypted = false;
      try {
        await s3.send(new GetBucketEncryptionCommand({ Bucket: name }));
        encrypted = true;
      } catch {}

      let isPublic = false;
      try {
        const pol = await s3.send(new GetBucketPolicyStatusCommand({ Bucket: name }));
        isPublic = !!pol?.PolicyStatus?.IsPublic;
      } catch {
        try {
          const acl = await s3.send(new GetBucketAclCommand({ Bucket: name }));
          isPublic = (acl.Grants || []).some(
            (g) =>
              g.Grantee?.URI?.includes("AllUsers") ||
              g.Grantee?.URI?.includes("AuthenticatedUsers")
          );
        } catch {}
      }

      results.push({ name, region, encrypted, isPublic });
    }

    res.json({ ok: true, count: results.length, buckets: results });
  } catch (err) {
    console.error("buckets error:", err);
    res.status(500).json({ ok: false, error: err.message || String(err) });
  }
});

/**
 * GET /cis-results
 * Runs 5 CIS-style checks and stores results in DynamoDB
 */
app.get("/cis-results", async (req, res) => {
  try {
    const cis = [];

    // --- S3 checks
    const { S3Client, ListBucketsCommand, GetBucketPolicyStatusCommand, GetBucketEncryptionCommand } = await import("@aws-sdk/client-s3");
    const s3 = new S3Client({});
    const list = await s3.send(new ListBucketsCommand({}));

    const publicBuckets = [];
    const unencryptedBuckets = [];

    for (const b of list.Buckets || []) {
      const name = b.Name;
      try {
        const pol = await s3.send(new GetBucketPolicyStatusCommand({ Bucket: name }));
        if (pol?.PolicyStatus?.IsPublic) publicBuckets.push(name);
      } catch {}
      try {
        await s3.send(new GetBucketEncryptionCommand({ Bucket: name }));
      } catch {
        unencryptedBuckets.push(name);
      }
    }

    cis.push({ id: "s3-no-public", ok: publicBuckets.length === 0, evidence: publicBuckets });
    cis.push({ id: "s3-encrypted", ok: unencryptedBuckets.length === 0, evidence: unencryptedBuckets });

    // --- IAM root MFA
    const { IAMClient, GetAccountSummaryCommand } = await import("@aws-sdk/client-iam");
    const iam = new IAMClient({});
    let rootMfaEnabled = false;
    try {
      const summary = await iam.send(new GetAccountSummaryCommand({}));
      const map = summary?.SummaryMap || {};
      rootMfaEnabled = !!map["AccountMFAEnabled"];
    } catch {}
    cis.push({
      id: "root-mfa-enabled",
      ok: rootMfaEnabled,
      evidence: rootMfaEnabled ? "AccountMFAEnabled=1" : "AccountMFAEnabled=0 or unknown",
    });

    // --- CloudTrail enabled
    const { CloudTrailClient, DescribeTrailsCommand, GetTrailStatusCommand } = await import("@aws-sdk/client-cloudtrail");
    const ct = new CloudTrailClient({});
    let trailLogging = false;
    try {
      const d = await ct.send(new DescribeTrailsCommand({}));
      const trails = d?.trailList || [];
      for (const t of trails) {
        try {
          const st = await ct.send(new GetTrailStatusCommand({ Name: t.Name || t.TrailARN }));
          if (st?.IsLogging) {
            trailLogging = true;
            break;
          }
        } catch {}
      }
    } catch {}
    cis.push({
      id: "cloudtrail-enabled",
      ok: trailLogging,
      evidence: trailLogging ? "logging active" : "no active trail found",
    });

    // --- SG open ports
    const { EC2Client, DescribeSecurityGroupsCommand } = await import("@aws-sdk/client-ec2");
    const ec2 = new EC2Client({});
    const badSgs = [];
    try {
      const sgResp = await ec2.send(new DescribeSecurityGroupsCommand({}));
      for (const sg of sgResp.SecurityGroups || []) {
        for (const perm of sg.IpPermissions || []) {
          const from = perm.FromPort, to = perm.ToPort;
          const containsPort = (p) =>
            (from !== undefined && to !== undefined && p >= from && p <= to) ||
            from === p ||
            to === p;
          const portMatch = containsPort(22) || containsPort(3389) || perm.IpProtocol === "-1";
          if (portMatch && (perm.IpRanges || []).some((r) => r.CidrIp === "0.0.0.0/0")) {
            badSgs.push({ GroupId: sg.GroupId, GroupName: sg.GroupName });
          }
        }
      }
    } catch {}
    cis.push({ id: "sg-no-ssh-rdp-open", ok: badSgs.length === 0, evidence: badSgs });

    // --- Final payload
    const resultPayload = { timestamp: new Date().toISOString(), cis };

    // Save into DynamoDB
    try {
      const params = {
        TableName: DDB_TABLE,
        Item: {
          id: { S: `cis#${Date.now()}` },
          type: { S: "cis-results" },
          payload: { S: JSON.stringify(resultPayload) },
        },
      };
      await ddb.send(new PutItemCommand(params));
      console.log("Saved CIS results into DynamoDB table:", DDB_TABLE);
    } catch (e) {
      console.error("DDB save failed:", e);
    }

    // Save also to file (fallback)
    await fs.writeFile("./cis-results.json", JSON.stringify(resultPayload, null, 2));

    res.json({ ok: true, result: resultPayload });
  } catch (err) {
    console.error("cis-results error:", err);
    res.status(500).json({ ok: false, error: err.message || String(err) });
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
