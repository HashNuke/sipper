defmodule Sipper.Error do
  @moduledoc """
  Redacted managed-client error.

  `kind` and `stage` classify the failure. `status` is a received SIP code when
  applicable and `retry_after` is seconds, never an instruction to replay. The
  summary is fixed local text. No credential, digest, raw challenge or body is
  stored here.
  """

  @enforce_keys [:kind, :stage, :summary]
  defstruct kind: nil,
            stage: nil,
            status: nil,
            retry_after: nil,
            summary: "",
            correlation: nil,
            incomplete: []

  @type kind ::
          :invalid_option
          | :invalid_target
          | :unreachable_bind
          | :unsupported
          | :not_owner
          | :stale_handle
          | :expired_exchange
          | :busy
          | :closing
          | :ua_down
          | :withdrawn
          | :admission_unknown
          | :drain_incomplete
          | :limit
          | :transport
          | :timer_b
          | :timer_f
          | :options_deadline
          | :sip_final
          | :malformed_response
          | :auth_required
          | :auth_scope
          | :auth_rejected
          | :auth_exhausted
          | :auth_unavailable
          | :binding_missing
          | :invalid_expiry
          | :missing_answer
          | :missing_offer
          | :answer_unavailable
          | :ack_failed
          | :protocol
          | :tls_identity
          | :tls_handshake
          | :secure_route_required
          | :dns_unavailable
          | :no_route
          | :glare
          | :change_rejected
          | :reliable_required
          | :prack_failed
          | :sequence_gap
          | :update_disallowed
          | :interval_refused
          | :refresh_failed
          | :flow_failed
          | :outbound_required
          | :refer_denied
          | :notify_timeout
          | :invalid_notify
          | :no_gruu

  @type stage ::
          :admit
          | :route
          | :authenticate
          | :options
          | :register
          | :remove
          | :invite
          | :ack
          | :cancel
          | :bye
          | :negotiate
          | :prack
          | :update
          | :session
          | :flow
          | :refer
          | :notify
          | :drain

  @type t :: %__MODULE__{
          kind: kind(),
          stage: stage(),
          status: 100..699 | nil,
          retry_after: non_neg_integer() | nil,
          summary: String.t(),
          correlation: reference() | nil,
          incomplete: [reference()]
        }

  @doc "Builds a redacted error with a fixed local summary."
  @spec new(kind(), stage(), keyword()) :: t()
  def new(kind, stage, opts \\ []) do
    %__MODULE__{
      kind: kind,
      stage: stage,
      status: opts[:status],
      retry_after: opts[:retry_after],
      summary: opts[:summary] || default_summary(kind, stage),
      correlation: opts[:correlation],
      incomplete: opts[:incomplete] || []
    }
  end

  @spec default_summary(kind(), stage()) :: String.t()
  defp default_summary(:withdrawn, _), do: "withdrawn before first INVITE write"
  defp default_summary(:invalid_option, stage), do: "invalid option at #{stage}"
  defp default_summary(:invalid_target, stage), do: "invalid target at #{stage}"
  defp default_summary(:transport, stage), do: "transport failure at #{stage}"
  defp default_summary(:timer_f, stage), do: "transaction expired at #{stage}"
  defp default_summary(:options_deadline, stage), do: "operation deadline expired at #{stage}"
  defp default_summary(:auth_unavailable, stage), do: "credential holder unavailable at #{stage}"
  defp default_summary(:timer_b, stage), do: "INVITE transaction expired at #{stage}"
  defp default_summary(:sip_final, stage), do: "SIP final response at #{stage}"
  defp default_summary(:auth_required, stage), do: "credentials required at #{stage}"
  defp default_summary(:no_route, stage), do: "no route at #{stage}"
  defp default_summary(:dns_unavailable, stage), do: "DNS unavailable at #{stage}"
  defp default_summary(kind, stage), do: "#{kind} at #{stage}"
end

defimpl Inspect, for: Sipper.Error do
  def inspect(error, _opts) do
    "#Sipper.Error<#{error.kind} stage=#{error.stage} status=#{inspect(error.status)} " <>
      "summary=#{inspect(error.summary)}>"
  end
end
