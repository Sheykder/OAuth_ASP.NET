using System.Security.Claims;

public class CompanyAdminClaimsTransformation : IClaimsTransformation
{
    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        var clone = principal.Clone();
        var newIdentity = (ClaimsIdentity)clone.Identity!;

        var email = principal.FindFirstValue(ClaimTypes.Email);
        if (email != null && email.EndsWith("@mycompany.com"))
        {
            newIdentity.AddClaim(new Claim(ClaimTypes.Role, "Admin"));
        }

        return Task.FromResult(clone);
    }
}