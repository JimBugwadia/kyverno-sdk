package user

import "cel.dev/cel-go/common/types"

var ServiceAccountType = types.NewObjectType("user.ServiceAccount")

type ServiceAccount struct {
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}
