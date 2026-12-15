using CyberGuard.Infrastructure.MachineLearning;

namespace CyberGuard.UnitTests;

public class CalibrationTableTests
{
    private static readonly CalibrationTable Table = new() { X = new[] { 0.1, 0.5, 0.9 }, Y = new[] { 0.0, 0.4, 1.0 } };

    [Theory]
    [InlineData(0.0, 0.0)]   // below range -> first value
    [InlineData(0.1, 0.0)]
    [InlineData(0.3, 0.2)]   // linear between 0.1 and 0.5
    [InlineData(0.5, 0.4)]
    [InlineData(0.7, 0.7)]
    [InlineData(1.0, 1.0)]   // above range -> last value
    public void Apply_InterpolatesLikeSklearnIsotonic(double raw, double expected)
    {
        Assert.Equal(expected, Table.Apply(raw), 6);
    }
}
