package controller

import (
	"testing"
	"time"

	"github.com/mumeinosato/cloudflare-tunnel-ingress-controller/pkg/exposure"
	"github.com/stretchr/testify/assert"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAccessRequirementsFromIngress(t *testing.T) {
	ingress := func(annotations map[string]string) networkingv1.Ingress {
		return networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Annotations: annotations},
			Spec:       networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{Host: "a.example.com"}, {Host: "b.example.com"}}},
		}
	}

	assert.Empty(t, AccessRequirementsFromIngress(ingress(nil)))

	annotated := ingress(map[string]string{AnnotationAccessPolicy: "users, on call admins"})
	policies := []string{"users", "on call admins"}
	assert.Equal(t, []exposure.AccessRequirement{
		{Hostname: "a.example.com", PolicyNames: policies},
		{Hostname: "b.example.com", PolicyNames: policies},
	}, AccessRequirementsFromIngress(annotated))

	// an empty value is a mistake to report, not a request to publish without protection
	assert.Equal(t, []exposure.AccessRequirement{
		{Hostname: "a.example.com"},
		{Hostname: "b.example.com"},
	}, AccessRequirementsFromIngress(ingress(map[string]string{AnnotationAccessPolicy: " "})))

	now := metav1.NewTime(time.Now())
	annotated.DeletionTimestamp = &now
	assert.Empty(t, AccessRequirementsFromIngress(annotated))
}
