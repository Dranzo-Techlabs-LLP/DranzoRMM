using System.Net;
using System.Text.Json;
using Dranzo.Tests.Infra;
using Microsoft.EntityFrameworkCore;

namespace Dranzo.Tests;

/// <summary>Employee name and ID on a device: from the installer, from the enrollment token, and edited in the dashboard.</summary>
[Collection("server")]
public class DeviceEmployeeTests(ServerFixture fx)
{
    private static string? Str(JsonElement e, string name) => e.GetProperty(name).ValueKind == JsonValueKind.Null ? null : e.GetProperty(name).GetString();

    [Fact]
    public async Task Installer_values_are_stored_and_searchable()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var (response, agent) = await TestAgent.TryEnrollAsync(fx, org.Token, "emp-laptop-1", employeeName: "  Asha Menon ", employeeId: "WHC-0042");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await agent.DisposeAsync();

        var admin = await fx.AdminAsync();
        var d = await admin.GetJsonAsync($"/api/v1/devices/{agent.DeviceId}");
        Assert.Equal("Asha Menon", Str(d, "employeeName"));
        Assert.Equal("WHC-0042", Str(d, "employeeId"));
        Assert.Equal("installer", Str(d, "employeeSource"));

        var byName = await admin.GetJsonAsync($"/api/v1/devices?organizationId={org.OrgId}&search=asha");
        Assert.Equal(1, byName.GetProperty("total").GetInt32());
        Assert.Equal("WHC-0042", Str(byName.GetProperty("items")[0], "employeeId"));
        var byId = await admin.GetJsonAsync($"/api/v1/devices?organizationId={org.OrgId}&search=whc-0042");
        Assert.Equal(1, byId.GetProperty("total").GetInt32());

        var audit = (await admin.GetJsonAsync($"/api/v1/audit?organizationId={org.OrgId}&action=device.enroll&pageSize=5")).GetProperty("items");
        Assert.Contains("Asha Menon", audit[0].GetRawText());
    }

    [Fact]
    public async Task Missing_or_blank_values_leave_the_device_unassigned()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var (response, agent) = await TestAgent.TryEnrollAsync(fx, org.Token, "emp-laptop-2", employeeName: "   ", employeeId: "");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await agent.DisposeAsync();
        var d = await (await fx.AdminAsync()).GetJsonAsync($"/api/v1/devices/{agent.DeviceId}");
        Assert.Null(Str(d, "employeeName"));
        Assert.Null(Str(d, "employeeId"));
        Assert.Null(Str(d, "employeeSource"));
    }

    [Theory]
    [InlineData("name-too-long")]
    [InlineData("id-too-long")]
    [InlineData("quote")]
    [InlineData("control")]
    public async Task Invalid_installer_values_are_rejected_without_using_the_token(string kind)
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var admin = await fx.AdminAsync();
        var one = await admin.PostJsonAsync("/api/v1/enrollment-tokens", new { siteId = org.SiteId, name = "single", maxUses = 1 });
        var token = one.GetProperty("token").GetString()!;
        var (name, id) = kind switch
        {
            "name-too-long" => (new string('a', 101), "1"),
            "id-too-long" => ("Asha", new string('1', 65)),
            "quote" => ("Asha \" --server https://evil", "1"),
            _ => ("Asha\nMenon", "1"),
        };
        var (bad, _) = await TestAgent.TryEnrollAsync(fx, token, "emp-bad", employeeName: name, employeeId: id);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        // The single-use token is still usable.
        var (good, agent) = await TestAgent.TryEnrollAsync(fx, token, "emp-good");
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        await agent.DisposeAsync();
    }

    [Fact]
    public async Task Employee_named_on_the_token_wins_over_the_installer()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var admin = await fx.AdminAsync();
        var created = await admin.PostJsonAsync("/api/v1/enrollment-tokens",
            new { siteId = org.SiteId, name = "Ravi's laptop", maxUses = 1, employeeName = "Ravi Kumar", employeeId = "WHC-0007" });
        var token = created.GetProperty("token").GetString()!;
        var listed = await admin.GetJsonAsync($"/api/v1/enrollment-tokens?organizationId={org.OrgId}");
        Assert.Contains(listed.EnumerateArray(), t => Str(t, "employeeName") == "Ravi Kumar" && Str(t, "employeeId") == "WHC-0007");

        var (response, agent) = await TestAgent.TryEnrollAsync(fx, token, "emp-laptop-3", employeeName: "Someone Else", employeeId: "X-1");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await agent.DisposeAsync();
        var d = await admin.GetJsonAsync($"/api/v1/devices/{agent.DeviceId}");
        Assert.Equal("Ravi Kumar", Str(d, "employeeName"));
        Assert.Equal("WHC-0007", Str(d, "employeeId"));
        Assert.Equal("token", Str(d, "employeeSource"));
    }

    [Fact]
    public async Task Token_with_invalid_employee_values_is_refused()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var admin = await fx.AdminAsync();
        var r = await admin.PostAsync("/api/v1/enrollment-tokens", new { siteId = org.SiteId, name = "x", employeeName = "a\"b" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Admin_sets_changes_and_clears_the_employee_and_each_change_is_audited()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var (response, agent) = await TestAgent.TryEnrollAsync(fx, org.Token, "emp-laptop-4", employeeName: "Typed At Install", employeeId: "T-1");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await agent.DisposeAsync();
        var admin = await fx.AdminAsync();
        var url = $"/api/v1/devices/{agent.DeviceId}";

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PatchAsync(url, new { employee = new { name = "Neha Thomas", id = "WHC-0100" } })).StatusCode);
        var d = await admin.GetJsonAsync(url);
        Assert.Equal("Neha Thomas", Str(d, "employeeName"));
        Assert.Equal("WHC-0100", Str(d, "employeeId"));
        Assert.Equal("dashboard", Str(d, "employeeSource"));

        // Other PATCH fields leave the employee alone.
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PatchAsync(url, new { tags = new[] { "finance" } })).StatusCode);
        Assert.Equal("Neha Thomas", Str(await admin.GetJsonAsync(url), "employeeName"));

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PatchAsync(url, new { employee = new { name = new string('n', 101), id = "" } })).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PatchAsync(url, new { employee = new { name = "", id = " " } })).StatusCode);
        d = await admin.GetJsonAsync(url);
        Assert.Null(Str(d, "employeeName"));
        Assert.Null(Str(d, "employeeId"));
        Assert.Null(Str(d, "employeeSource"));

        var changes = await fx.DbAsync(db => db.AuditEvents.Where(a => a.Action == "device.employee" && a.TargetId == agent.DeviceId.ToString()).CountAsync());
        Assert.Equal(2, changes);
    }

    [Fact]
    public async Task Changing_the_employee_needs_devices_manage()
    {
        var org = await fx.SeedOrgAsync("Emp " + Guid.NewGuid().ToString("N")[..6]);
        var (response, agent) = await TestAgent.TryEnrollAsync(fx, org.Token, "emp-laptop-5");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await agent.DisposeAsync();
        var viewer = await fx.CreateUserAsync($"viewer-{Guid.NewGuid():N}@example.test", Dranzo.Domain.BuiltInRoles.ReadOnly, Dranzo.Domain.ScopeType.Organization, org.OrgId);
        var r = await viewer.PatchAsync($"/api/v1/devices/{agent.DeviceId}", new { employee = new { name = "Not Allowed", id = "1" } });
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
    }
}
