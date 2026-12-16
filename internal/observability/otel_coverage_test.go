package observability

import (
	"context"
	"errors"
	"expvar"
	"testing"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestStartOTELExporterConstructorErrors(t *testing.T) {
	prevMetric := newOTLPMetricExporter
	prevTrace := newOTLPTraceExporter
	t.Cleanup(func() {
		newOTLPMetricExporter = prevMetric
		newOTLPTraceExporter = prevTrace
	})

	newOTLPMetricExporter = func(context.Context, ...otlpmetrichttp.Option) (*otlpmetrichttp.Exporter, error) {
		return nil, errors.New("metric exporter boom")
	}
	if _, err := StartOTELMetrics(context.Background(), nil, OTELMetricsConfig{Enabled: true}); err == nil {
		t.Fatal("want StartOTELMetrics exporter error")
	}

	newOTLPTraceExporter = func(context.Context, ...otlptracehttp.Option) (*otlptrace.Exporter, error) {
		return nil, errors.New("trace exporter boom")
	}
	if _, err := StartOTELTraces(context.Background(), nil, OTELTracesConfig{Enabled: true}); err == nil {
		t.Fatal("want StartOTELTraces exporter error")
	}
}

func TestStartOTELMetricsGaugeError(t *testing.T) {
	prev := newInt64ObservableGauge
	t.Cleanup(func() { newInt64ObservableGauge = prev })
	newInt64ObservableGauge = func(otelmetric.Meter, string, ...otelmetric.Int64ObservableGaugeOption) (otelmetric.Int64ObservableGauge, error) {
		return nil, errors.New("gauge boom")
	}
	if _, err := StartOTELMetrics(context.Background(), nil, OTELMetricsConfig{Enabled: true}); err == nil {
		t.Fatal("want gauge creation error")
	}
}

func TestStartOTELMetricsRegisterCallbackError(t *testing.T) {
	// RegisterCallback fails when an observable belongs to another meter.
	// The int-gauge seam is the only way to hand it one: Float64ObservableGauge
	// and RegisterCallback are not themselves replaceable, and a real meter
	// never fails those calls on the names this function uses.
	other := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()))
	t.Cleanup(func() { _ = other.Shutdown(context.Background()) })
	foreign, err := other.Meter("other").Int64ObservableGauge("foreign.int")
	if err != nil {
		t.Fatal(err)
	}
	prev := newInt64ObservableGauge
	t.Cleanup(func() { newInt64ObservableGauge = prev })
	newInt64ObservableGauge = func(otelmetric.Meter, string, ...otelmetric.Int64ObservableGaugeOption) (otelmetric.Int64ObservableGauge, error) {
		return foreign, nil
	}
	if _, err := StartOTELMetrics(context.Background(), nil, OTELMetricsConfig{Enabled: true}); err == nil {
		t.Fatal("want RegisterCallback error for a gauge from another meter")
	}
}

func TestObserveAerolVMExpvarsCancelledContext(t *testing.T) {
	// The periodic reader does not invoke the callback with an already
	// cancelled context, so the early return has to be called directly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := observeAerolVMExpvars(ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestObserveAerolVMExpvarsCancelledAndHappy(t *testing.T) {
	// metric.Observer has an unexported method, so drive observeAerolVMExpvars
	// through a real Meter callback rather than a hand-rolled fake.
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	meter := provider.Meter("coverage95")
	intGauge, err := meter.Int64ObservableGauge("aerolvm.expvar.int64")
	if err != nil {
		t.Fatal(err)
	}
	floatGauge, err := meter.Float64ObservableGauge("aerolvm.expvar.float64")
	if err != nil {
		t.Fatal(err)
	}

	// Reuse published vars across -count>1 / race runs; New* panics on reuse.
	if v := expvar.Get("aerolvm_obs_callback_int"); v != nil {
		v.(*expvar.Int).Set(7)
	} else {
		expvar.NewInt("aerolvm_obs_callback_int").Set(7)
	}
	if v := expvar.Get("aerolvm_obs_callback_float"); v != nil {
		v.(*expvar.Float).Set(1.25)
	} else {
		expvar.NewFloat("aerolvm_obs_callback_float").Set(1.25)
	}

	if _, err := meter.RegisterCallback(func(ctx context.Context, observer otelmetric.Observer) error {
		return observeAerolVMExpvars(ctx, observer, intGauge, floatGauge)
	}, intGauge, floatGauge); err != nil {
		t.Fatal(err)
	}

	// Cancelled collect should hit the ctx.Err early-return inside observeAerolVMExpvars.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	var rm metricdata.ResourceMetrics
	_ = reader.Collect(canceled, &rm)

	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("happy collect: %v", err)
	}
}
