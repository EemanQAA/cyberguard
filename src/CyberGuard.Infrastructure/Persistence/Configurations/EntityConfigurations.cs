using CyberGuard.Domain.Entities;
using CyberGuard.Infrastructure.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace CyberGuard.Infrastructure.Persistence.Configurations;

// Every user-owned table: UUID PK, FK to AspNetUsers with ON DELETE CASCADE so that
// deleting an account cascades everywhere in one operation (Table 9 / UC-03).

public class PasswordCheckConfiguration : IEntityTypeConfiguration<PasswordCheck>
{
    public void Configure(EntityTypeBuilder<PasswordCheck> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.LengthBucket).HasMaxLength(8).IsRequired();
        b.HasIndex(x => new { x.UserId, x.CheckedAt });
        b.ToTable(t => t.HasCheckConstraint("CK_PasswordChecks_Score", "\"Score\" BETWEEN 0 AND 100"));
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class UrlScanConfiguration : IEntityTypeConfiguration<UrlScan>
{
    public void Configure(EntityTypeBuilder<UrlScan> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Url).HasMaxLength(2048).IsRequired();
        b.HasIndex(x => new { x.UserId, x.ScannedAt });
        b.ToTable(t =>
        {
            t.HasCheckConstraint("CK_UrlScans_RiskScore", "\"RiskScore\" BETWEEN 0 AND 100");
            t.HasCheckConstraint("CK_UrlScans_HeuristicScore", "\"HeuristicScore\" BETWEEN 0 AND 100");
        });
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<ModelVersion>().WithMany().HasForeignKey(x => x.ModelVersionId).OnDelete(DeleteBehavior.Restrict);
        b.HasOne<IpGeolocation>().WithMany().HasForeignKey(x => x.IpGeolocationId).OnDelete(DeleteBehavior.SetNull);
    }
}

public class PiiScanConfiguration : IEntityTypeConfiguration<PiiScan>
{
    public void Configure(EntityTypeBuilder<PiiScan> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.SourceLabel).HasMaxLength(100);
        b.HasIndex(x => new { x.UserId, x.ScannedAt });
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class SavedReportConfiguration : IEntityTypeConfiguration<SavedReport>
{
    public void Configure(EntityTypeBuilder<SavedReport> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Title).HasMaxLength(100).IsRequired();
        b.Property(x => x.Note).HasMaxLength(1000);
        b.HasIndex(x => new { x.UserId, x.UpdatedAt });
        b.ToTable(t => t.HasCheckConstraint(
            "CK_SavedReports_ExactlyOneScan",
            "num_nonnulls(\"PasswordCheckId\", \"UrlScanId\", \"PiiScanId\") = 1"));
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<PasswordCheck>().WithMany().HasForeignKey(x => x.PasswordCheckId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<UrlScan>().WithMany().HasForeignKey(x => x.UrlScanId).OnDelete(DeleteBehavior.Cascade);
        b.HasOne<PiiScan>().WithMany().HasForeignKey(x => x.PiiScanId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class WordlistEntryConfiguration : IEntityTypeConfiguration<WordlistEntry>
{
    public void Configure(EntityTypeBuilder<WordlistEntry> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Word).HasMaxLength(64).IsRequired();
        b.Property(x => x.Category).HasMaxLength(20);
        b.HasIndex(x => new { x.UserId, x.Word }).IsUnique();
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class AlertConfiguration : IEntityTypeConfiguration<Alert>
{
    public void Configure(EntityTypeBuilder<Alert> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Message).HasMaxLength(500).IsRequired();
        // Open-alert count for the hygiene score (Table 9): only rows that are not Reviewed.
        b.HasIndex(x => new { x.UserId, x.Status }).HasFilter("\"Status\" <> 2");
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class RefreshTokenConfiguration : IEntityTypeConfiguration<RefreshToken>
{
    public void Configure(EntityTypeBuilder<RefreshToken> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
        b.HasIndex(x => x.TokenHash).IsUnique();
        b.HasIndex(x => x.FamilyId);
        b.HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

public class IpGeolocationConfiguration : IEntityTypeConfiguration<IpGeolocation>
{
    public void Configure(EntityTypeBuilder<IpGeolocation> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Ip).HasMaxLength(64).IsRequired();
        b.HasIndex(x => x.Ip).IsUnique();
    }
}

public class ModelVersionConfiguration : IEntityTypeConfiguration<ModelVersion>
{
    public void Configure(EntityTypeBuilder<ModelVersion> b)
    {
        b.HasKey(x => x.Id);
        b.Property(x => x.Id).HasDefaultValueSql("gen_random_uuid()");
        b.Property(x => x.Version).HasMaxLength(50).IsRequired();
        b.Property(x => x.Algorithm).HasMaxLength(100).IsRequired();
        b.Property(x => x.FileSha256).HasMaxLength(64);
        b.Property(x => x.MetricsJson).IsRequired();
        b.HasIndex(x => x.Version).IsUnique();
        b.HasIndex(x => x.IsActive).HasFilter("\"IsActive\" = true").IsUnique();
    }
}

public class ApplicationUserConfiguration : IEntityTypeConfiguration<ApplicationUser>
{
    public void Configure(EntityTypeBuilder<ApplicationUser> b)
    {
        b.Property(x => x.DisplayName).HasMaxLength(50).IsRequired().HasDefaultValue("");
    }
}
