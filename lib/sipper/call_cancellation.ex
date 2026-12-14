defmodule Sipper.CallCancellation do
  @moduledoc false

  @type cause ::
          :setup_timeout
          | :ring_timeout
          | :local
          | :media_failed
          | :owner_down
          | :closing
          | {:failed, Sipper.Error.t()}
  @type phase :: :calling | :proceeding | :cancelling
  @type event :: :stop | :success | :terminated | :refused
  @type action :: :wait | :cancel | :ack_bye | :cancelled | :final_acked

  # The account owns the endpoint. Only owner loss leaves a usable
  # transaction layer for RFC 3261 sections 9.1 and 15.1.
  @spec loss(:account | :owner | :responder, Sipper.CallFlow.phase()) ::
          :stop | :cancel | :decline | :bye | :keep
  def loss(:account, _phase), do: :stop
  def loss(:responder, :answering), do: :decline
  def loss(:responder, _phase), do: :keep
  def loss(:owner, :calling), do: :cancel
  def loss(:owner, :answering), do: :decline
  def loss(:owner, :confirmed), do: :bye
  def loss(:owner, :ending), do: :keep
  def loss(:owner, :ended), do: :keep

  # RFC 3261 §§9.1 and 15.1.1. Termination intent is latched once.
  @type intent :: :local | :media_failed
  @spec termination(Sipper.CallFlow.phase(), intent()) ::
          {:cancel | :decline | :bye, intent()} | :keep
  def termination(:calling, cause), do: {:cancel, cause}
  def termination(:answering, cause), do: {:decline, cause}
  def termination(:confirmed, cause), do: {:bye, cause}
  def termination(_, _), do: :keep

  # RFC 3261 §§9.1, 13.2.2.4. Only INVITE responses enter this reducer.
  # A final response to CANCEL never resolves the INVITE transaction.
  @spec step(phase(), event(), cause()) :: {action(), cause()}
  def step(:calling, :stop, cause), do: {:wait, cause}
  def step(:proceeding, :stop, cause), do: {:cancel, cause}
  def step(:cancelling, :stop, cause), do: {:wait, cause}
  def step(_phase, :success, cause), do: {:ack_bye, cause}
  def step(:cancelling, :terminated, cause), do: {:cancelled, cause}
  def step(_phase, _final, cause), do: {:final_acked, cause}
end
