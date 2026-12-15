using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CyberGuard.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class FinalSubmissionFeatures : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_SavedReports_UserId",
                table: "SavedReports");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_UserId_Status",
                table: "Alerts");

            // Data fixes so existing rows on the shared database satisfy the new limits.
            migrationBuilder.Sql("UPDATE \"WordlistEntries\" SET \"Word\" = left(\"Word\", 64) WHERE length(\"Word\") > 64;");
            migrationBuilder.Sql("UPDATE \"WordlistEntries\" SET \"Category\" = left(\"Category\", 20) WHERE length(\"Category\") > 20;");
            migrationBuilder.Sql("UPDATE \"SavedReports\" SET \"Note\" = left(\"Note\", 1000) WHERE length(\"Note\") > 1000;");

            migrationBuilder.AlterColumn<string>(
                name: "Word",
                table: "WordlistEntries",
                type: "character varying(64)",
                maxLength: 64,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(100)",
                oldMaxLength: 100);

            migrationBuilder.AlterColumn<string>(
                name: "Category",
                table: "WordlistEntries",
                type: "character varying(20)",
                maxLength: 20,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AddColumn<int>(
                name: "HeuristicScore",
                table: "UrlScans",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<double>(
                name: "MlProbability",
                table: "UrlScans",
                type: "double precision",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "RulesOnly",
                table: "UrlScans",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "VerdictAt",
                table: "UrlScans",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "Note",
                table: "SavedReports",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Title",
                table: "SavedReports",
                type: "character varying(100)",
                maxLength: 100,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "UpdatedAt",
                table: "SavedReports",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTimeOffset(new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)));

            migrationBuilder.AddColumn<int>(
                name: "CharacterCount",
                table: "PiiScans",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "RiskLevel",
                table: "PiiScans",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "SourceLabel",
                table: "PiiScans",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "HasDigit",
                table: "PasswordChecks",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "HasMinLength",
                table: "PasswordChecks",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "HasSymbol",
                table: "PasswordChecks",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "HasUpperAndLower",
                table: "PasswordChecks",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "LengthBucket",
                table: "PasswordChecks",
                type: "character varying(8)",
                maxLength: 8,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<bool>(
                name: "NoRepeatedPatterns",
                table: "PasswordChecks",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<int>(
                name: "Score",
                table: "PasswordChecks",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<string>(
                name: "Algorithm",
                table: "ModelVersions",
                type: "character varying(100)",
                maxLength: 100,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "FileSha256",
                table: "ModelVersions",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "MetricsJson",
                table: "ModelVersions",
                type: "text",
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<double>(
                name: "Threshold",
                table: "ModelVersions",
                type: "double precision",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DisplayName",
                table: "AspNetUsers",
                type: "character varying(50)",
                maxLength: 50,
                nullable: false,
                defaultValue: "");

            migrationBuilder.Sql("UPDATE \"UrlScans\" SET \"HeuristicScore\" = \"RiskScore\", \"RulesOnly\" = true;");
            migrationBuilder.Sql("UPDATE \"SavedReports\" SET \"Title\" = 'Saved report', \"UpdatedAt\" = \"CreatedAt\" WHERE \"Title\" = '';");
            migrationBuilder.Sql("UPDATE \"PiiScans\" SET \"RiskLevel\" = 1 WHERE \"FindingCount\" > 0;");
            migrationBuilder.Sql("UPDATE \"PasswordChecks\" SET \"Score\" = LEAST(100, GREATEST(0, round(\"EntropyBits\" / 80.0 * 100)))::int, \"LengthBucket\" = '8-11' WHERE \"LengthBucket\" = '';");
            migrationBuilder.Sql("UPDATE \"AspNetUsers\" SET \"DisplayName\" = left(split_part(\"Email\", '@', 1), 50) WHERE \"DisplayName\" = '';");
            migrationBuilder.Sql("UPDATE \"ModelVersions\" SET \"MetricsJson\" = '{}' WHERE \"MetricsJson\" = '';");
            migrationBuilder.Sql("UPDATE \"ModelVersions\" SET \"Algorithm\" = 'Heuristic rules' WHERE \"Algorithm\" = '';");
            // Collapse duplicate version rows (if any) before the unique index is created.
            migrationBuilder.Sql(@"
UPDATE ""UrlScans"" u SET ""ModelVersionId"" = k.keep_id
FROM (SELECT ""Id"", first_value(""Id"") OVER (PARTITION BY ""Version"" ORDER BY ""IsActive"" DESC, ""CreatedAt"") AS keep_id FROM ""ModelVersions"") k
WHERE u.""ModelVersionId"" = k.""Id"" AND k.""Id"" <> k.keep_id;
DELETE FROM ""ModelVersions"" m USING (SELECT ""Id"", first_value(""Id"") OVER (PARTITION BY ""Version"" ORDER BY ""IsActive"" DESC, ""CreatedAt"") AS keep_id FROM ""ModelVersions"") k
WHERE m.""Id"" = k.""Id"" AND k.""Id"" <> k.keep_id;");

            migrationBuilder.AddCheckConstraint(
                name: "CK_UrlScans_HeuristicScore",
                table: "UrlScans",
                sql: "\"HeuristicScore\" BETWEEN 0 AND 100");

            migrationBuilder.CreateIndex(
                name: "IX_SavedReports_UserId_UpdatedAt",
                table: "SavedReports",
                columns: new[] { "UserId", "UpdatedAt" });

            migrationBuilder.AddCheckConstraint(
                name: "CK_PasswordChecks_Score",
                table: "PasswordChecks",
                sql: "\"Score\" BETWEEN 0 AND 100");

            migrationBuilder.CreateIndex(
                name: "IX_ModelVersions_Version",
                table: "ModelVersions",
                column: "Version",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_UserId_Status",
                table: "Alerts",
                columns: new[] { "UserId", "Status" },
                filter: "\"Status\" <> 2");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_UrlScans_HeuristicScore",
                table: "UrlScans");

            migrationBuilder.DropIndex(
                name: "IX_SavedReports_UserId_UpdatedAt",
                table: "SavedReports");

            migrationBuilder.DropCheckConstraint(
                name: "CK_PasswordChecks_Score",
                table: "PasswordChecks");

            migrationBuilder.DropIndex(
                name: "IX_ModelVersions_Version",
                table: "ModelVersions");

            migrationBuilder.DropIndex(
                name: "IX_Alerts_UserId_Status",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "HeuristicScore",
                table: "UrlScans");

            migrationBuilder.DropColumn(
                name: "MlProbability",
                table: "UrlScans");

            migrationBuilder.DropColumn(
                name: "RulesOnly",
                table: "UrlScans");

            migrationBuilder.DropColumn(
                name: "VerdictAt",
                table: "UrlScans");

            migrationBuilder.DropColumn(
                name: "Title",
                table: "SavedReports");

            migrationBuilder.DropColumn(
                name: "UpdatedAt",
                table: "SavedReports");

            migrationBuilder.DropColumn(
                name: "CharacterCount",
                table: "PiiScans");

            migrationBuilder.DropColumn(
                name: "RiskLevel",
                table: "PiiScans");

            migrationBuilder.DropColumn(
                name: "SourceLabel",
                table: "PiiScans");

            migrationBuilder.DropColumn(
                name: "HasDigit",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "HasMinLength",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "HasSymbol",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "HasUpperAndLower",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "LengthBucket",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "NoRepeatedPatterns",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "Score",
                table: "PasswordChecks");

            migrationBuilder.DropColumn(
                name: "Algorithm",
                table: "ModelVersions");

            migrationBuilder.DropColumn(
                name: "FileSha256",
                table: "ModelVersions");

            migrationBuilder.DropColumn(
                name: "MetricsJson",
                table: "ModelVersions");

            migrationBuilder.DropColumn(
                name: "Threshold",
                table: "ModelVersions");

            migrationBuilder.DropColumn(
                name: "DisplayName",
                table: "AspNetUsers");

            migrationBuilder.AlterColumn<string>(
                name: "Word",
                table: "WordlistEntries",
                type: "character varying(100)",
                maxLength: 100,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(64)",
                oldMaxLength: 64);

            migrationBuilder.AlterColumn<string>(
                name: "Category",
                table: "WordlistEntries",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(20)",
                oldMaxLength: 20,
                oldNullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "Note",
                table: "SavedReports",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(1000)",
                oldMaxLength: 1000,
                oldNullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_SavedReports_UserId",
                table: "SavedReports",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_UserId_Status",
                table: "Alerts",
                columns: new[] { "UserId", "Status" });
        }
    }
}
